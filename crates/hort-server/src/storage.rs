//! Storage adapter dispatch.
//!
//! Given a [`StorageConfig`], return an `Arc<dyn StoragePort>` the
//! composition root can hand to `build_app_context`. This module is the
//! only place the binary depends on the concrete storage adapters — the
//! rest of the binary is generic over `StoragePort`.

use std::sync::Arc;

use hort_adapters_storage::builders::{build_s3_ports, build_s3_storage, S3StorageOpts};
use hort_adapters_storage::{FilesystemMetadataMirror, FilesystemStorage};
use hort_config::ExtraTrustAnchors;
use hort_domain::ports::metadata_mirror_store::MetadataMirrorStore;
use hort_domain::ports::stateful_upload_staging::StatefulUploadStagingPort;
use hort_domain::ports::storage::StoragePort;

use crate::config::{S3SseMode, StorageConfig};

/// Configured storage ports, with object-store staging present for S3.
pub struct StoragePorts {
    pub storage: Arc<dyn StoragePort>,
    pub metadata_mirror: Arc<dyn MetadataMirrorStore>,
    pub object_store_staging: Option<Arc<dyn StatefulUploadStagingPort>>,
}

/// Build the configured storage adapter.
///
/// `extra_trust_anchors` is threaded in from the composition root
/// (ADR 0010). When `Some`, the extra CA bundle is applied to
/// the S3 client's root certificate store via
/// [`hort_adapters_storage::builders::S3StorageOpts`]. The filesystem backend
/// is unaffected (no TLS). Composition owns the parse; this function never
/// reads `HORT_EXTRA_CA_BUNDLE` itself.
pub fn build(
    cfg: &StorageConfig,
    extra_trust_anchors: Option<&ExtraTrustAnchors>,
) -> anyhow::Result<Arc<dyn StoragePort>> {
    match cfg {
        StorageConfig::Filesystem { root } => Ok(Arc::new(FilesystemStorage::new(root.clone()))),
        StorageConfig::S3 {
            bucket,
            region,
            endpoint,
            force_path_style,
            allow_http,
            access_key_id,
            secret_access_key,
            sse_mode,
        } => {
            let opts = S3StorageOpts {
                bucket,
                region,
                endpoint: endpoint.as_deref(),
                force_path_style: *force_path_style,
                allow_http: *allow_http,
                access_key: access_key_id,
                secret_key: secret_access_key,
                extra_trust_anchors,
                sse_mode: sse_mode.as_ref().map(S3SseMode::to_adapter),
            };
            let adapter = build_s3_storage(&opts)?;
            Ok(Arc::new(adapter))
        }
    }
}

/// Build CAS, the raw upstream-metadata mirror, and stateful upload staging
/// from one `StorageConfig`, sharing a single S3 backend.
///
/// This is the composition-root entry point for the `serve` path, which needs
/// all three ports. It exists so the S3 branch constructs its
/// object-store handle once (one reqwest client and one connection pool)
/// and shares it among the three adapter ports (ADR 0026).
/// An earlier wiring called [`build`] and a separate
/// `build_metadata_mirror`, which built the S3 object store twice (a duplicate
/// client + pool); this combined builder replaces that pair on the serve path.
/// [`build`] remains for callers that need only the CAS half (e.g. `scrub`,
/// which never touches the mirror).
///
/// - **Filesystem**: CAS and mirror are cheap `PathBuf` holders; staging is
///   constructed later with its own configured directory and boot check.
/// - **S3 / object store**: the adapter builder shares one object-store handle
///   among all three ports.
pub fn build_with_mirror(
    cfg: &StorageConfig,
    extra_trust_anchors: Option<&ExtraTrustAnchors>,
) -> anyhow::Result<StoragePorts> {
    match cfg {
        StorageConfig::Filesystem { root } => Ok(StoragePorts {
            storage: Arc::new(FilesystemStorage::new(root.clone())),
            metadata_mirror: Arc::new(FilesystemMetadataMirror::new(root.clone())),
            object_store_staging: None,
        }),
        StorageConfig::S3 {
            bucket,
            region,
            endpoint,
            force_path_style,
            allow_http,
            access_key_id,
            secret_access_key,
            sse_mode,
        } => {
            let opts = S3StorageOpts {
                bucket,
                region,
                endpoint: endpoint.as_deref(),
                force_path_style: *force_path_style,
                allow_http: *allow_http,
                access_key: access_key_id,
                secret_key: secret_access_key,
                extra_trust_anchors,
                sse_mode: sse_mode.as_ref().map(S3SseMode::to_adapter),
            };
            // Build the object store exactly once and share it.
            let ports = build_s3_ports(&opts)?;
            Ok(StoragePorts {
                storage: ports.storage,
                metadata_mirror: ports.metadata_mirror,
                object_store_staging: Some(ports.stateful_upload_staging),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_port_follows_storage_backend() {
        let filesystem = build_with_mirror(
            &StorageConfig::Filesystem {
                root: std::path::PathBuf::from("/tmp/hort-storage-selection-test"),
            },
            None,
        )
        .unwrap();
        assert!(filesystem.object_store_staging.is_none());

        let s3 = build_with_mirror(
            &StorageConfig::S3 {
                bucket: "test-bucket".into(),
                region: "us-east-1".into(),
                endpoint: Some("https://s3.example.com".into()),
                force_path_style: true,
                allow_http: false,
                access_key_id: "test-access".into(),
                secret_access_key: "test-secret".into(),
                sse_mode: None,
            },
            None,
        )
        .unwrap();
        assert!(s3.object_store_staging.is_some());
    }
}
