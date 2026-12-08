//! Object-store implementation of session-addressed upload staging.
//!
//! `upload-staging/` is separate from both `cas/` and the CAS writer's `.staging/`.
//! These non-CAS objects are addressed only through `StatefulUploadStagingPort`,
//! never through `StoragePort`. Final content still enters CAS through `put`.
//!
//! Manifests require atomic conditional `Create` and `Update` writes. An S3-compatible
//! endpoint must implement `If-Match`; `NotImplemented` is a configuration error,
//! never permission to overwrite without a condition. Deletion retains a tombstone
//! until the retention window has elapsed, then `list` reaps at most `max` tombstones
//! while walking the entire prefix and returning at most `max` live entries. The
//! retention must exceed the longest accepted append. A session is limited to
//! [`MAX_CHUNKS_PER_SESSION`] (1024) chunks. Once reached, the caller ends the
//! session and the client must start a new upload.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::{StreamExt, TryStreamExt};
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, UpdateVersion};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use hort_domain::error::{DomainError, DomainResult};
use hort_domain::ports::stateful_upload_staging::{
    StagedUpload, StagingAppend, StagingListing, StagingOwner, StatefulUploadStagingPort,
};
use hort_domain::ports::BoxFuture;

const ROOT: &str = "upload-staging";
const PART_SIZE: usize = 5 * 1024 * 1024;
const READ_SIZE: usize = 64 * 1024;
/// Bound the manifest and finalize-time object GET count for one upload.
pub const MAX_CHUNKS_PER_SESSION: usize = 1024;
/// Longer than the default OCI session lifetime; the caller must keep this above
/// its maximum accepted append duration when constructing the adapter.
pub const DEFAULT_TOMBSTONE_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Chunk {
    seq: u64,
    start_offset: u64,
    len: u64,
    trim_to: Option<u64>,
}

impl Chunk {
    fn effective_len(&self) -> u64 {
        self.trim_to.unwrap_or(self.len)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    owner: String,
    session_id: Uuid,
    last_written_at: DateTime<Utc>,
    deleted_at: Option<DateTime<Utc>>,
    chunks: Vec<Chunk>,
}

impl Manifest {
    fn len(&self) -> u64 {
        self.chunks.iter().map(Chunk::effective_len).sum()
    }
}

pub(crate) fn session_prefix(owner: StagingOwner, id: Uuid) -> Path {
    Path::from(format!("{ROOT}/{owner}/{id}"))
}

pub(crate) fn manifest_key(owner: StagingOwner, id: Uuid) -> Path {
    session_prefix(owner, id).join("manifest.json")
}

pub(crate) fn chunk_key(owner: StagingOwner, id: Uuid, seq: u64) -> Path {
    session_prefix(owner, id)
        .join("chunks")
        .join(format!("{seq:08}"))
}

fn failure(phase: &str, error: &object_store::Error) -> DomainError {
    let hint = if matches!(error, object_store::Error::NotImplemented { .. }) {
        " (conditional writes must be supported by this object store)"
    } else {
        ""
    };
    DomainError::Invariant(format!("stateful upload staging {phase}: {error}{hint}"))
}

fn not_found(id: Uuid) -> DomainError {
    DomainError::NotFound {
        entity: "stateful_upload_staging",
        id: id.to_string(),
    }
}

/// Shared object-store staging. Instances can hand off a session through one bucket.
#[derive(Clone)]
pub struct ObjectStoreStatefulUploadStaging {
    store: Arc<dyn ObjectStore>,
    tombstone_retention: Duration,
}

impl ObjectStoreStatefulUploadStaging {
    /// Construct with the default tombstone retention.
    pub fn new(store: Arc<dyn ObjectStore>) -> Self {
        Self {
            store,
            tombstone_retention: DEFAULT_TOMBSTONE_RETENTION,
        }
    }

    async fn read_manifest(&self, key: &Path) -> DomainResult<Option<(Manifest, UpdateVersion)>> {
        let result = match self.store.get(key).await {
            Ok(result) => result,
            Err(object_store::Error::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(failure("manifest read", &e)),
        };
        let version = UpdateVersion {
            e_tag: result.meta.e_tag.clone(),
            version: result.meta.version.clone(),
        };
        let bytes = result
            .bytes()
            .await
            .map_err(|e| failure("manifest body", &e))?;
        let manifest = serde_json::from_slice(&bytes).map_err(|e| {
            DomainError::Invariant(format!("stateful upload staging manifest decode: {e}"))
        })?;
        Ok(Some((manifest, version)))
    }

    async fn write_manifest(
        &self,
        key: &Path,
        manifest: &Manifest,
        mode: PutMode,
    ) -> DomainResult<UpdateVersion> {
        let bytes = serde_json::to_vec(manifest)
            .expect("manifest contains only JSON-serializable strings, numbers, and timestamps");
        self.store
            .put_opts(
                key,
                bytes.into(),
                PutOptions {
                    mode,
                    ..Default::default()
                },
            )
            .await
            .map(UpdateVersion::from)
            .map_err(|e| failure("conditional manifest write", &e))
    }

    async fn remove_prefix(&self, prefix: &Path) -> DomainResult<()> {
        let mut objects = self.store.list(Some(prefix));
        while let Some(meta) = objects.next().await {
            let path = meta.map_err(|e| failure("prefix listing", &e))?.location;
            if path.as_ref().ends_with("/manifest.json") {
                continue;
            }
            match self.store.delete(&path).await {
                Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                Err(e) => return Err(failure("prefix delete", &e)),
            }
        }
        Ok(())
    }

    async fn upload_chunk(
        &self,
        key: &Path,
        stream: &mut (dyn AsyncRead + Send + Unpin),
        limit: u64,
    ) -> DomainResult<(u64, bool)> {
        let mut upload = self
            .store
            .put_multipart_opts(key, Default::default())
            .await
            .map_err(|e| failure("multipart start", &e))?;
        let mut total = 0u64;
        let mut part = Vec::with_capacity(PART_SIZE);
        let mut buf = vec![0u8; READ_SIZE];
        while total < limit {
            let take = usize::try_from((limit - total).min(READ_SIZE as u64)).unwrap_or(READ_SIZE);
            let n = stream.read(&mut buf[..take]).await.map_err(|e| {
                DomainError::Invariant(format!("stateful upload staging input read: {e}"))
            })?;
            if n == 0 {
                break;
            }
            total += n as u64;
            part.extend_from_slice(&buf[..n]);
            if part.len() >= PART_SIZE {
                upload
                    .put_part(std::mem::take(&mut part).into())
                    .await
                    .map_err(|e| failure("multipart part", &e))?;
            }
        }
        if !part.is_empty() {
            upload
                .put_part(part.into())
                .await
                .map_err(|e| failure("multipart final part", &e))?;
        }
        if total == 0 {
            upload
                .abort()
                .await
                .map_err(|e| failure("multipart abort", &e))?;
        } else {
            upload
                .complete()
                .await
                .map_err(|e| failure("multipart complete", &e))?;
        }
        let mut probe = [0u8; 1];
        let truncated = total == limit
            && stream.read(&mut probe).await.map_err(|e| {
                DomainError::Invariant(format!("stateful upload staging limit probe: {e}"))
            })? != 0;
        Ok((total, truncated))
    }
}

impl StatefulUploadStagingPort for ObjectStoreStatefulUploadStaging {
    fn append_at(
        &self,
        owner: StagingOwner,
        id: Uuid,
        offset: u64,
        limit: u64,
        mut stream: Box<dyn AsyncRead + Send + Unpin>,
    ) -> BoxFuture<'_, DomainResult<StagingAppend>> {
        Box::pin(async move {
            let key = manifest_key(owner, id);
            let (mut manifest, version) = match self.read_manifest(&key).await? {
                Some(found) => found,
                None => {
                    if offset != 0 {
                        return Err(DomainError::Invariant(
                            "stateful upload staging offset gap".into(),
                        ));
                    }
                    let empty = Manifest {
                        owner: owner.to_string(),
                        session_id: id,
                        last_written_at: Utc::now(),
                        deleted_at: None,
                        chunks: Vec::new(),
                    };
                    let version = self.write_manifest(&key, &empty, PutMode::Create).await?;
                    (empty, version)
                }
            };
            if manifest.deleted_at.is_some() {
                return Err(not_found(id));
            }
            if manifest.owner != owner.as_str() || manifest.session_id != id {
                return Err(DomainError::Invariant(
                    "stateful upload staging manifest identity mismatch".into(),
                ));
            }
            if offset > manifest.len() {
                return Err(DomainError::Invariant(
                    "stateful upload staging offset gap".into(),
                ));
            }
            if offset < manifest.len() {
                manifest.chunks.retain_mut(|chunk| {
                    if chunk.start_offset >= offset {
                        return false;
                    }
                    if chunk.start_offset + chunk.effective_len() > offset {
                        chunk.trim_to = Some(offset - chunk.start_offset);
                    }
                    true
                });
            }
            if manifest.chunks.len() >= MAX_CHUNKS_PER_SESSION {
                return Err(DomainError::StagingChunkLimitExceeded {
                    max_chunks: MAX_CHUNKS_PER_SESSION,
                });
            }
            let seq = Uuid::new_v4().as_u128() as u64;
            let (written, truncated) = self
                .upload_chunk(&chunk_key(owner, id, seq), &mut *stream, limit)
                .await?;
            if written > 0 {
                manifest.chunks.push(Chunk {
                    seq,
                    start_offset: offset,
                    len: written,
                    trim_to: None,
                });
            }
            manifest.last_written_at = Utc::now();
            self.write_manifest(&key, &manifest, PutMode::Update(version))
                .await?;
            Ok(StagingAppend {
                total: offset + written,
                truncated,
            })
        })
    }

    fn stream_read(
        &self,
        owner: StagingOwner,
        id: Uuid,
    ) -> BoxFuture<'_, DomainResult<Box<dyn AsyncRead + Send + Unpin>>> {
        Box::pin(async move {
            let (manifest, _) = self
                .read_manifest(&manifest_key(owner, id))
                .await?
                .ok_or_else(|| not_found(id))?;
            if manifest.deleted_at.is_some() {
                return Err(not_found(id));
            }
            let store = Arc::clone(&self.store);
            let chunks = futures::stream::iter(manifest.chunks)
                .then(move |chunk| {
                    let store = Arc::clone(&store);
                    async move {
                        let result = store
                            .get(&chunk_key(owner, id, chunk.seq))
                            .await
                            .map_err(std::io::Error::other)?;
                        let bytes = result
                            .into_stream()
                            .map(|item| item.map_err(std::io::Error::other));
                        let reader = StreamReader::new(bytes).take(chunk.effective_len());
                        Ok::<_, std::io::Error>(ReaderStream::new(reader))
                    }
                })
                .try_flatten();
            Ok(Box::new(StreamReader::new(Box::pin(chunks))) as Box<dyn AsyncRead + Send + Unpin>)
        })
    }

    fn delete(&self, owner: StagingOwner, id: Uuid) -> BoxFuture<'_, DomainResult<()>> {
        Box::pin(async move {
            let key = manifest_key(owner, id);
            let mut tombstoned = false;
            for _ in 0..3 {
                let Some((mut manifest, version)) = self.read_manifest(&key).await? else {
                    return Ok(());
                };
                if manifest.deleted_at.is_some() {
                    tombstoned = true;
                    break;
                }
                manifest.deleted_at = Some(Utc::now());
                let bytes = serde_json::to_vec(&manifest).expect(
                    "manifest contains only JSON-serializable strings, numbers, and timestamps",
                );
                match self
                    .store
                    .put_opts(
                        &key,
                        bytes.into(),
                        PutOptions {
                            mode: PutMode::Update(version),
                            ..Default::default()
                        },
                    )
                    .await
                {
                    Ok(_) => {
                        tombstoned = true;
                        break;
                    }
                    Err(object_store::Error::Precondition { .. }) => continue,
                    Err(e) => return Err(failure("conditional tombstone write", &e)),
                }
            }
            if !tombstoned {
                return Err(DomainError::Invariant(
                    "stateful upload staging tombstone contention".into(),
                ));
            }
            self.remove_prefix(&session_prefix(owner, id)).await
        })
    }

    fn list(&self, max: usize) -> BoxFuture<'_, DomainResult<StagingListing>> {
        Box::pin(async move {
            let mut objects = self.store.list(Some(&Path::from(ROOT)));
            let mut entries = Vec::new();
            let mut reaped = 0usize;
            while let Some(meta) = objects.next().await {
                let meta = meta.map_err(|e| failure("staging listing", &e))?;
                if !meta.location.as_ref().ends_with("/manifest.json") {
                    continue;
                }
                let Some((manifest, _)) = self.read_manifest(&meta.location).await? else {
                    continue;
                };
                if let Some(deleted_at) = manifest.deleted_at {
                    if reaped < max
                        && Utc::now()
                            .signed_duration_since(deleted_at)
                            .to_std()
                            .unwrap_or_default()
                            >= self.tombstone_retention
                    {
                        let prefix =
                            Path::from(meta.location.as_ref().trim_end_matches("/manifest.json"));
                        self.remove_prefix(&prefix).await?;
                        match self.store.delete(&meta.location).await {
                            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                            Err(e) => return Err(failure("tombstone reap", &e)),
                        }
                        reaped += 1;
                    }
                } else if entries.len() < max {
                    entries.push(StagedUpload {
                        owner: Some(manifest.owner),
                        session_id: manifest.session_id,
                        last_written_at: Some(manifest.last_written_at),
                    });
                }
            }
            Ok(StagingListing::Present(entries))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use futures::stream::BoxStream;
    use hort_domain::ports::storage::StoragePort;
    use object_store::memory::InMemory;
    use object_store::{
        CopyOptions, GetOptions, GetResult, GetResultPayload, ListResult, MultipartUpload,
        ObjectMeta, PutMultipartOptions, PutPayload, PutResult, UploadPart,
    };
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const OCI: StagingOwner = StagingOwner::new("oci");
    const LFS: StagingOwner = StagingOwner::new("lfs");

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Fault {
        Get,
        GetNotFound,
        Body,
        List,
        Delete,
        Put,
        NotImplemented,
        Precondition,
        Start,
        Part,
        Complete,
        Abort,
    }

    #[derive(Debug)]
    struct FaultStore {
        inner: InMemory,
        fault: Mutex<Option<(Fault, usize)>>,
    }

    impl std::fmt::Display for FaultStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("fault store")
        }
    }

    impl FaultStore {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: InMemory::new(),
                fault: Mutex::new(None),
            })
        }

        fn fail_next(&self, fault: Fault) {
            self.fail_times(fault, 1);
        }

        fn fail_times(&self, fault: Fault, times: usize) {
            *self.fault.lock().unwrap() = Some((fault, times));
        }

        fn take(&self, fault: Fault) -> bool {
            let mut slot = self.fault.lock().unwrap();
            match *slot {
                Some((selected, remaining)) if selected == fault => {
                    *slot = (remaining > 1).then_some((fault, remaining - 1));
                    true
                }
                _ => false,
            }
        }
    }

    fn store_error() -> object_store::Error {
        object_store::Error::Generic {
            store: "fault store",
            source: Box::new(std::io::Error::other("injected failure")),
        }
    }

    fn precondition(path: &Path) -> object_store::Error {
        object_store::Error::Precondition {
            path: path.to_string(),
            source: Box::new(std::io::Error::other("injected race")),
        }
    }

    fn not_implemented() -> object_store::Error {
        object_store::Error::NotImplemented {
            operation: "conditional put".into(),
            implementer: "fault store".into(),
        }
    }

    #[derive(Debug)]
    struct FaultUpload {
        inner: Box<dyn MultipartUpload>,
        fault: Fault,
    }

    #[async_trait::async_trait]
    impl MultipartUpload for FaultUpload {
        fn put_part(&mut self, data: PutPayload) -> UploadPart {
            if self.fault == Fault::Part {
                return Box::pin(async { Err(store_error()) });
            }
            self.inner.put_part(data)
        }

        async fn complete(&mut self) -> object_store::Result<PutResult> {
            if self.fault == Fault::Complete {
                return Err(store_error());
            }
            self.inner.complete().await
        }

        async fn abort(&mut self) -> object_store::Result<()> {
            if self.fault == Fault::Abort {
                return Err(store_error());
            }
            self.inner.abort().await
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for FaultStore {
        async fn put_opts(
            &self,
            location: &Path,
            payload: PutPayload,
            opts: PutOptions,
        ) -> object_store::Result<PutResult> {
            if self.take(Fault::Precondition) {
                return Err(precondition(location));
            }
            if self.take(Fault::Put) {
                return Err(store_error());
            }
            if self.take(Fault::NotImplemented) {
                return Err(not_implemented());
            }
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &Path,
            opts: PutMultipartOptions,
        ) -> object_store::Result<Box<dyn MultipartUpload>> {
            if self.take(Fault::Start) {
                return Err(store_error());
            }
            let inner = self.inner.put_multipart_opts(location, opts).await?;
            let fault = [Fault::Part, Fault::Complete, Fault::Abort]
                .into_iter()
                .find(|f| self.take(*f));
            Ok(match fault {
                Some(fault) => Box::new(FaultUpload { inner, fault }),
                None => inner,
            })
        }

        async fn get_opts(
            &self,
            location: &Path,
            opts: GetOptions,
        ) -> object_store::Result<GetResult> {
            if self.take(Fault::Get) {
                return Err(store_error());
            }
            if self.take(Fault::GetNotFound) {
                return Err(object_store::Error::NotFound {
                    path: location.to_string(),
                    source: Box::new(std::io::Error::other("vanished during listing")),
                });
            }
            let mut result = self.inner.get_opts(location, opts).await?;
            if self.take(Fault::Body) {
                result.payload = GetResultPayload::Stream(Box::pin(futures::stream::once(async {
                    Err(store_error())
                })));
            }
            Ok(result)
        }

        fn delete_stream(
            &self,
            locations: BoxStream<'static, object_store::Result<Path>>,
        ) -> BoxStream<'static, object_store::Result<Path>> {
            if self.take(Fault::Delete) {
                return Box::pin(futures::stream::once(async { Err(store_error()) }));
            }
            self.inner.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&Path>,
        ) -> BoxStream<'static, object_store::Result<ObjectMeta>> {
            if self.take(Fault::List) {
                return Box::pin(futures::stream::once(async { Err(store_error()) }));
            }
            self.inner.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&Path>,
        ) -> object_store::Result<ListResult> {
            self.inner.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &Path,
            to: &Path,
            opts: CopyOptions,
        ) -> object_store::Result<()> {
            self.inner.copy_opts(from, to, opts).await
        }
    }

    fn fault_pair() -> (Arc<FaultStore>, ObjectStoreStatefulUploadStaging) {
        let store = FaultStore::new();
        let adapter = ObjectStoreStatefulUploadStaging::new(store.clone());
        (store, adapter)
    }

    fn pair() -> (Arc<dyn ObjectStore>, ObjectStoreStatefulUploadStaging) {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let adapter = ObjectStoreStatefulUploadStaging::new(Arc::clone(&store));
        (store, adapter)
    }

    fn input(bytes: &'static [u8]) -> Box<dyn AsyncRead + Send + Unpin> {
        Box::new(std::io::Cursor::new(bytes))
    }

    async fn read(
        adapter: &ObjectStoreStatefulUploadStaging,
        owner: StagingOwner,
        id: Uuid,
    ) -> Vec<u8> {
        let mut reader = adapter.stream_read(owner, id).await.unwrap();
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).await.unwrap();
        bytes
    }

    fn invariant_has(result: DomainResult<impl Sized>, phase: &str) {
        match result {
            Err(DomainError::Invariant(message)) => assert!(message.contains(phase), "{message}"),
            _ => panic!("expected invariant failure containing {phase}"),
        }
    }

    struct FailingInput {
        first: Option<&'static [u8]>,
    }

    impl AsyncRead for FailingInput {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if let Some(first) = self.first.take() {
                buf.put_slice(first);
                std::task::Poll::Ready(Ok(()))
            } else {
                std::task::Poll::Ready(Err(std::io::Error::other("input failed")))
            }
        }
    }

    #[tokio::test]
    async fn manifest_and_listing_failures_are_reported_without_claiming_success() {
        let (store, adapter) = fault_pair();
        let id = Uuid::new_v4();
        store.fail_next(Fault::Get);
        invariant_has(
            adapter.append_at(OCI, id, 0, 1, input(b"a")).await,
            "manifest read",
        );
        store.fail_next(Fault::Put);
        invariant_has(
            adapter.append_at(OCI, id, 0, 1, input(b"a")).await,
            "conditional manifest write",
        );
        assert!(adapter.stream_read(OCI, id).await.is_err());
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        store.fail_next(Fault::Body);
        invariant_has(adapter.stream_read(OCI, id).await, "manifest body");
        store.fail_next(Fault::List);
        invariant_has(adapter.list(10).await, "staging listing");
        assert_eq!(read(&adapter, OCI, id).await, b"a");
    }

    #[tokio::test]
    async fn malformed_or_misaddressed_manifest_is_refused() {
        let (store, adapter) = pair();
        let id = Uuid::new_v4();
        let key = manifest_key(OCI, id);
        store
            .put(&key, Bytes::from_static(b"not json").into())
            .await
            .unwrap();
        invariant_has(
            adapter.append_at(OCI, id, 0, 1, input(b"a")).await,
            "manifest decode",
        );
        let wrong = Manifest {
            owner: LFS.to_string(),
            session_id: id,
            last_written_at: Utc::now(),
            deleted_at: None,
            chunks: Vec::new(),
        };
        store
            .put(&key, serde_json::to_vec(&wrong).unwrap().into())
            .await
            .unwrap();
        invariant_has(
            adapter.append_at(OCI, id, 0, 1, input(b"a")).await,
            "manifest identity mismatch",
        );
        assert!(adapter.list(10).await.is_ok());
    }

    #[tokio::test]
    async fn unsupported_conditional_writes_are_configuration_errors() {
        let (store, adapter) = fault_pair();
        let id = Uuid::new_v4();
        store.fail_next(Fault::NotImplemented);
        invariant_has(
            adapter.append_at(OCI, id, 0, 1, input(b"a")).await,
            "conditional writes must be supported",
        );
        assert!(adapter.stream_read(OCI, id).await.is_err());
    }

    #[tokio::test]
    async fn disappearing_manifest_during_list_is_skipped() {
        let (store, adapter) = fault_pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        store.fail_next(Fault::GetNotFound);
        assert!(
            matches!(adapter.list(10).await.unwrap(), StagingListing::Present(v) if v.is_empty())
        );
        assert_eq!(read(&adapter, OCI, id).await, b"a");
    }

    #[tokio::test]
    async fn reap_failure_retains_the_tombstone_for_a_later_attempt() {
        let (store, adapter) = fault_pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 0, input(b"")).await.unwrap();
        adapter.delete(OCI, id).await.unwrap();
        let key = manifest_key(OCI, id);
        let (mut manifest, version) = adapter.read_manifest(&key).await.unwrap().unwrap();
        manifest.deleted_at = Some(Utc::now() - chrono::Duration::days(2));
        adapter
            .write_manifest(&key, &manifest, PutMode::Update(version))
            .await
            .unwrap();
        store.fail_next(Fault::Delete);
        invariant_has(adapter.list(10).await, "tombstone reap");
        assert!(store.get(&key).await.is_ok());
        assert!(
            matches!(adapter.list(10).await.unwrap(), StagingListing::Present(v) if v.is_empty())
        );
        assert!(matches!(
            store.get(&key).await,
            Err(object_store::Error::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn multipart_failures_do_not_publish_chunks_in_the_manifest() {
        for (fault, phase, body) in [
            (Fault::Start, "multipart start", vec![b'a']),
            (Fault::Part, "multipart part", vec![b'a'; PART_SIZE]),
            (Fault::Part, "multipart final part", vec![b'a']),
            (Fault::Complete, "multipart complete", vec![b'a']),
            (Fault::Abort, "multipart abort", Vec::new()),
        ] {
            let (store, adapter) = fault_pair();
            let id = Uuid::new_v4();
            store.fail_next(fault);
            invariant_has(
                adapter
                    .append_at(
                        OCI,
                        id,
                        0,
                        body.len() as u64 + 1,
                        Box::new(std::io::Cursor::new(body)),
                    )
                    .await,
                phase,
            );
            assert_eq!(read(&adapter, OCI, id).await, b"");
        }
    }

    #[tokio::test]
    async fn input_and_probe_errors_leave_the_manifest_at_its_previous_offset() {
        for (first, limit, phase) in [(None, 1, "input read"), (Some(&b"a"[..]), 1, "limit probe")]
        {
            let (_, adapter) = pair();
            let id = Uuid::new_v4();
            adapter.append_at(OCI, id, 0, 1, input(b"z")).await.unwrap();
            invariant_has(
                adapter
                    .append_at(OCI, id, 1, limit, Box::new(FailingInput { first }))
                    .await,
                phase,
            );
            assert_eq!(read(&adapter, OCI, id).await, b"z");
        }
    }

    #[tokio::test]
    async fn delete_retries_preconditions_and_reports_exhaustion_or_cleanup_error() {
        let (store, adapter) = fault_pair();
        adapter.delete(OCI, Uuid::new_v4()).await.unwrap();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        store.fail_next(Fault::Precondition);
        adapter.delete(OCI, id).await.unwrap();
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));

        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"b")).await.unwrap();
        store.fail_times(Fault::Precondition, 3);
        invariant_has(adapter.delete(OCI, id).await, "tombstone contention");
        assert_eq!(read(&adapter, OCI, id).await, b"b");

        store.fail_next(Fault::Put);
        invariant_has(adapter.delete(OCI, id).await, "conditional tombstone write");
        assert_eq!(read(&adapter, OCI, id).await, b"b");

        store.fail_next(Fault::Delete);
        invariant_has(adapter.delete(OCI, id).await, "prefix delete");
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
    }

    #[test]
    fn keys_are_isolated_from_cas_and_multipart_temporaries() {
        let id = Uuid::new_v4();
        for path in [
            session_prefix(OCI, id),
            manifest_key(OCI, id),
            chunk_key(OCI, id, 42),
        ] {
            assert!(path.as_ref().starts_with("upload-staging/"));
            assert!(!path.as_ref().starts_with("cas/"));
            assert!(!path.as_ref().starts_with(".staging/"));
        }
        assert_eq!(
            manifest_key(OCI, id).as_ref(),
            format!("upload-staging/oci/{id}/manifest.json")
        );
        assert_eq!(
            chunk_key(OCI, id, 42).as_ref(),
            format!("upload-staging/oci/{id}/chunks/00000042")
        );
        assert_ne!(manifest_key(OCI, id), manifest_key(LFS, id));
    }

    #[tokio::test]
    async fn offset_gap_extend_and_limit_are_enforced() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        assert!(matches!(
            adapter.append_at(OCI, id, 1, 2, input(b"xy")).await,
            Err(DomainError::Invariant(_))
        ));
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
        assert_eq!(
            adapter
                .append_at(OCI, id, 0, 2, input(b"abc"))
                .await
                .unwrap(),
            StagingAppend {
                total: 2,
                truncated: true
            }
        );
        assert_eq!(
            adapter.append_at(OCI, id, 2, 1, input(b"z")).await.unwrap(),
            StagingAppend {
                total: 3,
                truncated: false
            }
        );
        assert_eq!(read(&adapter, OCI, id).await, b"abz");
        assert!(matches!(
            adapter.append_at(OCI, id, 4, 1, input(b"x")).await,
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(read(&adapter, OCI, id).await, b"abz");
    }

    #[tokio::test]
    async fn truncation_retains_only_the_prefix_of_a_chunk() {
        let (store, adapter) = pair();
        let id = Uuid::new_v4();
        adapter
            .append_at(OCI, id, 0, 6, input(b"abcdef"))
            .await
            .unwrap();
        adapter.append_at(OCI, id, 2, 1, input(b"Z")).await.unwrap();
        assert_eq!(read(&adapter, OCI, id).await, b"abZ");
        let (manifest, _) = adapter
            .read_manifest(&manifest_key(OCI, id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(manifest.chunks[0].trim_to, Some(2));
        assert_eq!(
            store
                .get(&chunk_key(OCI, id, manifest.chunks[0].seq))
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap(),
            Bytes::from_static(b"abcdef")
        );
        adapter
            .append_at(OCI, id, 1, 2, input(b"XY"))
            .await
            .unwrap();
        assert_eq!(read(&adapter, OCI, id).await, b"aXY");
    }

    #[tokio::test]
    async fn conditional_update_rejects_stale_version() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        let key = manifest_key(OCI, id);
        let (old, version) = adapter.read_manifest(&key).await.unwrap().unwrap();
        adapter.append_at(OCI, id, 1, 1, input(b"b")).await.unwrap();
        assert!(matches!(
            adapter
                .write_manifest(&key, &old, PutMode::Update(version))
                .await,
            Err(DomainError::Invariant(_))
        ));
        assert_eq!(read(&adapter, OCI, id).await, b"ab");
    }

    #[tokio::test]
    async fn tombstone_refuses_append_and_read_and_delete_is_idempotent() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        adapter.delete(OCI, id).await.unwrap();
        adapter.delete(OCI, id).await.unwrap();
        assert!(matches!(
            adapter.append_at(OCI, id, 1, 1, input(b"b")).await,
            Err(DomainError::NotFound { .. })
        ));
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
        assert!(
            matches!(adapter.list(10).await.unwrap(), StagingListing::Present(v) if v.is_empty())
        );
    }

    #[tokio::test]
    async fn zero_limit_does_not_consume_the_body() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        let result = adapter.append_at(OCI, id, 0, 0, input(b"x")).await.unwrap();
        assert_eq!(
            result,
            StagingAppend {
                total: 0,
                truncated: true
            }
        );
        assert!(read(&adapter, OCI, id).await.is_empty());
    }

    #[tokio::test]
    async fn large_chunk_streams_across_multipart_parts() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        let body = vec![b'x'; PART_SIZE + 1];
        let result = adapter
            .append_at(
                OCI,
                id,
                0,
                body.len() as u64,
                Box::new(std::io::Cursor::new(body.clone())),
            )
            .await
            .unwrap();
        assert_eq!(result.total, body.len() as u64);
        assert!(!result.truncated);
        assert_eq!(read(&adapter, OCI, id).await, body);
    }

    #[tokio::test]
    async fn concurrent_deletes_are_idempotent() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        let (a, b) = tokio::join!(adapter.delete(OCI, id), adapter.delete(OCI, id));
        a.unwrap();
        b.unwrap();
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn owners_with_the_same_session_id_are_isolated() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        adapter.append_at(LFS, id, 0, 1, input(b"b")).await.unwrap();
        adapter.delete(OCI, id).await.unwrap();
        assert_eq!(read(&adapter, LFS, id).await, b"b");
    }

    #[tokio::test]
    async fn delete_enumerates_unreferenced_chunks() {
        let (store, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        let orphan = chunk_key(OCI, id, 99);
        store
            .put(&orphan, Bytes::from_static(b"orphan").into())
            .await
            .unwrap();
        adapter.delete(OCI, id).await.unwrap();
        assert!(matches!(
            store.get(&orphan).await,
            Err(object_store::Error::NotFound { .. })
        ));
        assert!(store.get(&manifest_key(OCI, id)).await.is_ok());
    }

    #[tokio::test]
    async fn reap_walks_past_live_siblings_and_cleans_late_chunks() {
        let (store, adapter) = pair();
        let dead = Uuid::new_v4();
        adapter
            .append_at(OCI, dead, 0, 1, input(b"x"))
            .await
            .unwrap();
        adapter.delete(OCI, dead).await.unwrap();
        let late = chunk_key(OCI, dead, 100);
        store
            .put(&late, Bytes::from_static(b"late").into())
            .await
            .unwrap();
        let key = manifest_key(OCI, dead);
        let (mut manifest, version) = adapter.read_manifest(&key).await.unwrap().unwrap();
        manifest.deleted_at = Some(Utc::now() - chrono::Duration::days(2));
        adapter
            .write_manifest(&key, &manifest, PutMode::Update(version))
            .await
            .unwrap();
        for _ in 0..5 {
            let id = Uuid::new_v4();
            adapter.append_at(OCI, id, 0, 1, input(b"y")).await.unwrap();
        }
        let entries = match adapter.list(1).await.unwrap() {
            StagingListing::Present(entries) => entries,
            StagingListing::Absent => panic!("bucket exists"),
        };
        assert_eq!(entries.len(), 1);
        assert!(matches!(
            store.get(&late).await,
            Err(object_store::Error::NotFound { .. })
        ));
        assert!(matches!(
            store.get(&key).await,
            Err(object_store::Error::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn two_instances_handoff_without_local_state_and_cas_list_stays_isolated() {
        let (store, first) = pair();
        let second = ObjectStoreStatefulUploadStaging::new(Arc::clone(&store));
        let cas = crate::ObjectStoreStorage::new(store, "memory");
        let id = Uuid::new_v4();
        first.append_at(OCI, id, 0, 2, input(b"ab")).await.unwrap();
        second.append_at(OCI, id, 2, 2, input(b"cd")).await.unwrap();
        assert_eq!(read(&first, OCI, id).await, b"abcd");
        assert!(
            matches!(second.list(10).await.unwrap(), StagingListing::Present(v) if v.len() == 1 && v[0].owner.as_deref() == Some("oci"))
        );
        assert!(cas
            .list_all()
            .await
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .is_empty());
        second.delete(OCI, id).await.unwrap();
        assert!(matches!(
            first.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
    }

    #[tokio::test]
    async fn first_write_after_unobservable_sweep_is_an_ordinary_orphan() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        assert!(
            matches!(adapter.list(10).await.unwrap(), StagingListing::Present(v) if v.is_empty())
        );
        adapter.append_at(OCI, id, 0, 1, input(b"x")).await.unwrap();
        // The expired owner record cannot authorize finalize; the adapter has
        // only the staged bytes and reports the same owner and age as an abort.
        let entries = match adapter.list(10).await.unwrap() {
            StagingListing::Present(v) => v,
            StagingListing::Absent => panic!("bucket exists"),
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].owner.as_deref(), Some("oci"));
        assert!(entries[0].last_written_at.is_some());
        let key = manifest_key(OCI, id);
        let (mut manifest, version) = adapter.read_manifest(&key).await.unwrap().unwrap();
        manifest.last_written_at = Utc::now() - chrono::Duration::days(2);
        adapter
            .write_manifest(&key, &manifest, PutMode::Update(version))
            .await
            .unwrap();
        let aged = match adapter.list(10).await.unwrap() {
            StagingListing::Present(v) => v,
            StagingListing::Absent => panic!("bucket exists"),
        };
        assert!(aged[0].last_written_at.unwrap() < Utc::now() - chrono::Duration::days(1));
    }

    #[tokio::test]
    async fn tombstone_wins_over_in_flight_append() {
        let (_, adapter) = pair();
        let id = Uuid::new_v4();
        adapter.append_at(OCI, id, 0, 1, input(b"a")).await.unwrap();
        let (mut writer, reader) = tokio::io::duplex(16);
        let in_flight = adapter.clone();
        let task =
            tokio::spawn(async move { in_flight.append_at(OCI, id, 1, 1, Box::new(reader)).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        adapter.delete(OCI, id).await.unwrap();
        writer.write_all(b"b").await.unwrap();
        drop(writer);
        assert!(matches!(
            task.await.unwrap(),
            Err(DomainError::Invariant(_))
        ));
        assert!(matches!(
            adapter.stream_read(OCI, id).await,
            Err(DomainError::NotFound { .. })
        ));
    }
}
