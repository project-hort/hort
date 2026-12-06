//! Structural census: **every place in the core crates where a decision
//! could differ by format is found, and every one of them is classified.**
//!
//! ADR 0069 D1 gives a statement one author: the component whose code
//! change alters its truth. A decision in `hort-domain`, `hort-app` or
//! `hort-config` that differs by format is a statement about a format held
//! below the format, and D3 says a new format adds rows and never edits
//! another format's decision. This guard finds those places mechanically
//! and holds each against a checked-in classification, so a new one cannot
//! land unread: **an unclassified site turns it red.**
//!
//! The two halves are kept apart on purpose. `format_census` enumerates and
//! decides nothing; [`INVENTORY`] below says what each site is. A reviewer
//! reads the verdicts without reading the lexer, and the lexer can change
//! without anyone re-reading the verdicts.
//!
//! ## What is enumerated
//!
//! Production code of the three crates only. Each crate's module tree is
//! walked from `lib.rs`, so a module declared under a test-only attribute is
//! never reached, and every item under `#[cfg(test)]`,
//! `#[cfg(any(test, …))]` (the `test-support` feature, which only
//! dev-dependencies enable), `#[test]` or `#[tokio::test]` is removed before
//! anything is read. Comments are blanked and string literals reduced to a
//! mark, through the shared `rust_scan` lexer.
//!
//! - **Axis 1 — string-keyed decision sites.** A string literal or a named
//!   string `const`/`static` in a comparison (`==`, `!=`), a `match` or
//!   `matches!` pattern, the argument of a deciding call (`contains`,
//!   `starts_with`, `ends_with`, `strip_prefix`, `get`, …, the full list is
//!   `format_census::DECISION_METHODS`), an index, or a set-membership
//!   position: an element of an array or `vec!` literal, or a named string
//!   collection read as a set. Every element of a string-holding constant
//!   collection is a site. A scalar string constant is a site at every
//!   deciding read and, when its name or its value carries a format word,
//!   at its definition too: a constant like that decides by format wherever
//!   it is handed — a cache-key builder, a metric label, an edge kind —
//!   without ever sitting in a comparison. The same holds for a literal
//!   written inline: one shaped like a key (no whitespace, at most 80
//!   characters of identifier, path and media-type characters) that
//!   carries a format word is a site wherever it stands, which is how an
//!   edge kind written into a struct field or a task kind returned from
//!   `TaskHandler::kind` is seen.
//! - **Axis 2 — format-correlated variants.** Every production use of a
//!   variant [`CORRELATED`] declares, spelled `Enum::Variant`, or
//!   `Self::Variant` inside the enum's own `impl`. The vocabulary derives the
//!   candidates (below) and [`every_vocabulary_candidate_is_declared`] makes
//!   each one an explicit entry; enums a candidate test cannot see are
//!   declared by hand with their reason.
//! - **Axis 3 — structure.** Every member of the format contract —
//!   `FormatHandler` and every capability trait it hands back as
//!   `Option<&dyn …>` — every call to a format-named member, and every
//!   format-named module, function and type.
//!
//! **The vocabulary** is every word of every variant of `RepositoryFormat`,
//! `Ecosystem` and `ArtifactKind`, split at case and underscore boundaries,
//! less the [`HOMONYMS`]. An identifier names a format when one of its words
//! is in the vocabulary.
//!
//! ## The inventory
//!
//! Each [`Decision`] states a fact once, its owner under ADR 0069 D1, a
//! [`Disposition`], and the sites that spell it. A disposition is a gate
//! with its named remedy, a gate no remedy takes yet with the question that
//! has to be answered, an exclusion with its reason, or not a gate with its
//! reason. The reasons stand here, at the assertion; there is no allow-list
//! file.
//!
//! Sites are written one file per line (relative to `crates/`), then one
//! line per enclosing item — `Type::function`, a `const` name, `<module>` —
//! with its tokens; a deeper-indented line continues the tokens of the line
//! above. A token is what the scan reports: `lit:<value>`, `const:<NAME>`,
//! `Enum::Variant`, `member:<name>`, `call:<name>`, `module:<name>`, `fn`
//! or `type`. `prefix{a b c}` is shorthand for `prefixa prefixb prefixc`; a
//! token in double quotes is taken verbatim, which is how a literal holding
//! a space is written. `lit:*` matches every literal of an item and is
//! allowed only for prose tables.
//!
//! Three things fail the test: a site no entry claims, an entry that claims
//! no site (stale), and a site two entries claim.
//!
//! ## Blind spots
//!
//! What the scan cannot see, and therefore what a green run does not prove:
//!
//! - **A per-format numeric constant** — a byte cap or a timeout that is
//!   one format's — carries no string and no variant.
//! - **SQL text in the adapters, and every crate outside the three.** The
//!   gates already known out there, and the per-format statements moved out
//!   there to their owners, are listed in [`KNOWN_OUT_OF_SCOPE`] so they
//!   stay in view; the list is not a census of those crates.
//! - **A structural decision with no format-named function, module or
//!   type** and no literal or variant: a port member shaped for one
//!   protocol under a neutral name.
//! - **A format literal outside a deciding position that carries no format
//!   word, or is not shaped like a key**: an inline `"whl"`, a key with a
//!   space in it. Inside a deciding position it is a site whatever it says;
//!   outside one, only its format word makes it visible.
//! - **Indirection the lexer cannot follow**: a string a function returns
//!   and its caller compares, a local `let` binding compared later, a key
//!   assembled by `format!` or `concat!`, any code a macro generates.
//! - **The vocabulary's own reach.** A format concept no anchor variant
//!   names is invisible until it is declared by hand (`HashAlgorithm` and
//!   the PEP 440 enums are), and a homonym removed from the vocabulary
//!   hides every identifier it was the only format word of.
//! - **Name-level variant matching.** Two enums of one name in scope would
//!   be counted as one; [`every_correlated_enum_is_declared_once`] refuses
//!   that, and a variant imported bare is refused by
//!   [`no_correlated_variant_is_spelled_where_the_scan_cannot_follow_it`].

#![allow(clippy::expect_used)]

mod format_census;
mod rust_scan;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use format_census::{
    all_compiled_files, assert_no_production_path_attribute, candidate_variants, contract_members,
    enum_census, files_on_disk, holds_string, lex, names_a_format, production_sources, scan_file,
    unfollowable_variant_spellings, vocabulary, Axis, Context, Site, SiteKey, SourceFile,
    FORMAT_PORT_FILE, SCOPE_CRATES, VOCABULARY_ANCHORS,
};

/// Words of the anchor enums that are not format words where they occur
/// elsewhere, with the reason each is removed.
const HOMONYMS: &[(&str, &str)] = &[
    (
        "other",
        "`RepositoryFormat::Other` and `ArtifactKind::Other` are catch-alls, and `other` is \
         every fall-through in the codebase",
    ),
    (
        "unknown",
        "`Ecosystem::Unknown` is a catch-all, and so is every other `Unknown`",
    ),
    (
        "generic",
        "`RepositoryFormat::Generic` is a raw-file repository with no protocol",
    ),
    (
        "native",
        "the second half of `CondaNative`; every `native_*` identifier would read as conda",
    ),
    ("nu", "the first half of `NuGet` as the splitter reads it"),
    ("get", "the second half of `NuGet`; `get` is every accessor"),
    (
        "py",
        "the first half of `PyPI` and of `PyWheel`; `pypi` itself stays a format word",
    ),
    ("pi", "the second half of `PyPI` as the splitter reads it"),
    (
        "hex",
        "Erlang's Hex is a format, but `hex` is every hex-encoded digest",
    ),
    (
        "blob",
        "`OciBlob`'s `blob` is the store's word for any stored byte sequence",
    ),
];

/// An enum whose variants are axis-2 sites, and why. `"*"` is every
/// variant.
struct Correlated {
    enumeration: &'static str,
    variants: &'static [&'static str],
    why: &'static str,
}

const OCI_TOKEN: &str = "OCI's registry-token protocol";

const CORRELATED: &[Correlated] = &[
    // The anchors.
    Correlated {
        enumeration: "RepositoryFormat",
        variants: &["*"],
        why: "a vocabulary anchor",
    },
    Correlated {
        enumeration: "Ecosystem",
        variants: &["*"],
        why: "a vocabulary anchor",
    },
    Correlated {
        enumeration: "ArtifactKind",
        variants: &["*"],
        why: "a vocabulary anchor",
    },
    // Enums of a format-named module, or named for a format.
    Correlated {
        enumeration: "AdmissionRefusal",
        variants: &["*"],
        why: "OCI manifest admission",
    },
    Correlated {
        enumeration: "ChildOutcome",
        variants: &["*"],
        why: "OCI index-child ingest",
    },
    Correlated {
        enumeration: "ConfigRefusal",
        variants: &["*"],
        why: "the OCI image config",
    },
    Correlated {
        enumeration: "Declaration",
        variants: &["*"],
        why: "an OCI layer's declaration",
    },
    Correlated {
        enumeration: "DescriptorProblem",
        variants: &["*"],
        why: "an OCI descriptor",
    },
    Correlated {
        enumeration: "ExtractOutcome",
        variants: &["*"],
        why: "the wheel-metadata backfill",
    },
    Correlated {
        enumeration: "FetchClass",
        variants: &["*"],
        why: "one class is OCI manifests",
    },
    Correlated {
        enumeration: "GrantedActions",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "GroupMemberRole",
        variants: &["*"],
        why: "member roles of Maven, Go, OCI, Debian and Gradle artifacts",
    },
    Correlated {
        enumeration: "ImageDescriptorSlot",
        variants: &["*"],
        why: "an OCI image",
    },
    Correlated {
        enumeration: "KeyParseError",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "LayerRole",
        variants: &["*"],
        why: "an OCI layer's role",
    },
    Correlated {
        enumeration: "ManifestBlobRole",
        variants: &["*"],
        why: "an OCI manifest",
    },
    Correlated {
        enumeration: "ManifestDeliverability",
        variants: &["*"],
        why: "the OCI deliverability closure",
    },
    Correlated {
        enumeration: "ManifestRefusal",
        variants: &["*"],
        why: "an OCI manifest",
    },
    Correlated {
        enumeration: "MavenItem",
        variants: &["*"],
        why: "Maven's version grammar",
    },
    Correlated {
        enumeration: "MavenVersionPayload",
        variants: &["*"],
        why: "Maven's index",
    },
    Correlated {
        enumeration: "MetadataUrlSubject",
        variants: &["*"],
        why: "npm's and PyPI's download URLs",
    },
    Correlated {
        enumeration: "NodeConstituents",
        variants: &["*"],
        why: "an OCI manifest's nodes",
    },
    Correlated {
        enumeration: "OciArtifactRole",
        variants: &["*"],
        why: "OCI's storage paths",
    },
    Correlated {
        enumeration: "OciTokenExchangeError",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "OciVerifyOutcome",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "OciVerifyRejection",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "PerVersionPayload",
        variants: &["*"],
        why: "one variant per format",
    },
    Correlated {
        enumeration: "RepairOutcome",
        variants: &["*"],
        why: "the OCI membership backfill",
    },
    Correlated {
        enumeration: "ResourceType",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "ResultLabel",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "ScanUnit",
        variants: &["*"],
        why: "the composed OCI image",
    },
    Correlated {
        enumeration: "ScopeAction",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "SignatureCarriage",
        variants: &["*"],
        why: "OCI's signatures",
    },
    Correlated {
        enumeration: "SigningError",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "VerificationError",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "VerifyResultLabel",
        variants: &["*"],
        why: OCI_TOKEN,
    },
    Correlated {
        enumeration: "WheelMetadataServeOutcome",
        variants: &["*"],
        why: "PyPI's wheel metadata",
    },
    // A variant named for a format in an otherwise neutral enum.
    Correlated {
        enumeration: "DiscoveryResult",
        variants: &["OciUnsupported"],
        why: "names OCI",
    },
    Correlated {
        enumeration: "PrefetchSelfServiceResult",
        variants: &["OciUnsupported"],
        why: "names OCI",
    },
    Correlated {
        enumeration: "IngestResult",
        variants: &["WheelMetadataExtractFailed"],
        why: "names PyPI's wheel",
    },
    Correlated {
        enumeration: "LinterRule",
        variants: &["OciRepositoryRequiresScanBackends"],
        why: "names OCI",
    },
    Correlated {
        enumeration: "UpstreamErrorKind",
        variants: &["ManifestTooLarge", "VersionObjectTooLarge"],
        why: "an OCI manifest cap, and npm's version-object cap, which the vocabulary misses",
    },
    // Format concepts no anchor word names, declared by hand.
    Correlated {
        enumeration: "HashAlgorithm",
        variants: &["*"],
        why: "which digest a format's upstream publishes is that format's protocol",
    },
    Correlated {
        enumeration: "VerifiedIngestRequest",
        variants: &["*"],
        why: "protocol-native and upstream-published verification are per-format shapes",
    },
    Correlated {
        enumeration: "Pep440PreKind",
        variants: &["*"],
        why: "PyPI's version grammar",
    },
    Correlated {
        enumeration: "Pep440LocalSegment",
        variants: &["*"],
        why: "PyPI's version grammar",
    },
    Correlated {
        enumeration: "PrereleaseIdent",
        variants: &["*"],
        why: "the semver prerelease grammar npm orders by",
    },
    Correlated {
        enumeration: "PrefetchTrigger",
        variants: &["OnDistTagMove"],
        why: "named for npm's dist-tags",
    },
];

/// Statements outside the three crates, kept in view because the census
/// cannot see them: `(file, a token that still spells it, the fact)`.
///
/// Two kinds. A **gate** known to live out there — a decision held below
/// the format, which the census would classify if it could read the file.
/// And a **relocated statement** — a per-format fact the census used to find
/// in the core, now held by its owner outside the scope. A relocated
/// statement is not a gate any more, but no scan reaches it either, and it
/// is the only thing holding its invariant: its entry is what turns deleting
/// it red. [`the_known_out_of_scope_gates_are_still_where_they_were`] fails
/// when either kind moves, so the list cannot silently describe code that is
/// gone.
const KNOWN_OUT_OF_SCOPE: &[(&str, &str, &str)] = &[
    (
        "crates/hort-adapters-scanner-osv/src/cyclonedx.rs",
        "fn ecosystem_supported",
        "Whether OSV can verdict a format depends on the ecosystem its SBOM components carry. \
         Split owner: the format declares its ecosystem, OSV owns which ecosystems it matches.",
    ),
    (
        "crates/hort-adapters-scanner-trivy/src/workspace.rs",
        "const FORMAT_KINDS",
        "Which artifact kinds Trivy can materialise per format: the adapter's half of the \
         scanner reach whose core half is `hort-app/src/scanning.rs`.",
    ),
    (
        "crates/hort-http-core/src/middleware/auth.rs",
        "fn is_oci_path",
        "OCI's inbound auth posture, spelled as a path prefix a second time beside the \
         router's own `/v2/` carve-out.",
    ),
    (
        "crates/hort-http-core/src/router.rs",
        "path.starts_with(\"/v2/\")",
        "OCI's inbound auth carve-out: the `/v2/` prefix the router exempts.",
    ),
    // Which formats have a read-path upstream proxy. Relocated: no list in
    // the core states it any more. Each party that looks its format up in
    // `UpstreamProxyByFormat` asserts its own entry while it is built, and
    // that assertion is all that stands between it and a panic in
    // `for_format` on its first proxied request.
    (
        "crates/hort-http-cargo/src/lib.rs",
        "upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);",
        "Relocated: cargo's read path needs an upstream-proxy instance, asserted by the cargo \
         router constructor at mount.",
    ),
    (
        "crates/hort-http-maven/src/lib.rs",
        "upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);",
        "Relocated: Maven's read path needs an upstream-proxy instance, asserted by the Maven \
         router constructor at mount.",
    ),
    (
        "crates/hort-http-npm/src/lib.rs",
        "upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);",
        "Relocated: npm's read path needs an upstream-proxy instance, asserted by the npm \
         router constructor at mount.",
    ),
    (
        "crates/hort-http-oci/src/lib.rs",
        "ctx.upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);",
        "Relocated: OCI's read path needs an upstream-proxy instance, asserted by the OCI \
         router constructor every OCI route builder delegates to, at mount.",
    ),
    (
        "crates/hort-http-pypi/src/lib.rs",
        "upstream_proxy.assert_wired(&UPSTREAM_PROXY_FORMAT);",
        "Relocated: PyPI's read path needs an upstream-proxy instance, asserted by the PyPI \
         router constructor at mount.",
    ),
    (
        "crates/hort-formats-upstream/src/lib.rs",
        "upstream_proxy.assert_wired(format);",
        "Relocated: the upstream-metadata adapter's four dispatch branches each need an \
         upstream-proxy instance, asserted by its constructor.",
    ),
];

/// The prose-table decision: the only one allowed `lit:*`.
const PROSE_TABLES: &str = "prose-tables";

/// One classified decision.
struct Decision {
    /// A short stable name, for failure messages.
    id: &'static str,
    /// What is true, stated once.
    fact: &'static str,
    /// Who can be wrong about it: under ADR 0069 D1, the component whose
    /// code change alters the truth of the fact.
    owner: &'static str,
    disposition: Disposition,
    /// The sites, in the notation the module doc describes.
    sites: &'static str,
}

/// What happens to a decision.
enum Disposition {
    /// A gate, and the remedy that removes it.
    Remedy(&'static str),
    /// A gate no remedy takes yet: the question that has to be answered.
    Unresolved(&'static str),
    /// Deliberately outside the contract, and why.
    Exclusion(&'static str),
    /// Not a gate, and why.
    NotAGate(&'static str),
}

impl Disposition {
    fn reason(&self) -> &'static str {
        match self {
            Self::Remedy(r) | Self::Unresolved(r) | Self::Exclusion(r) | Self::NotAGate(r) => r,
        }
    }
}

use Disposition::{Exclusion, NotAGate, Remedy, Unresolved};

/// The classified inventory. Gates with a remedy first, then gates no
/// remedy takes yet, the exclusion, and what is not a gate.
const INVENTORY: &[Decision] = &[
    Decision {
        id: "scanner-reach",
        fact: "Which formats each scanner backend can return a verdict for.",
        owner: "Each scanner adapter (Trivy, OSV): only a change to the adapter changes what it \
                can decode.",
        disposition: Remedy(
            "Each scanner adapter declares its own reach and the apply path joins \
                             the declarations; these lists are deleted.",
        ),
        sites: r#"
        hort-app/src/scanning.rs
            OSV_FORMATS: lit:{cargo maven npm pypi}
            TRIVY_FORMATS: lit:{cargo maven npm oci pypi}
            scan_backend_applies_to: const:{OSV_FORMATS TRIVY_FORMATS} lit:{osv trivy}
        "#,
    },
    Decision {
        id: "scan-kind",
        fact: "Which artifact kind the scanner is told a stored artifact is.",
        owner: "The format handler, through `FormatHandler::scan_kind`.",
        disposition: Remedy(
            "Scan materialisation becomes a port the format implements, so the \
                             scanner stops matching on a closed domain enum of kinds.",
        ),
        sites: r#"
        hort-app/src/use_cases/scan_kind_resolution.rs
            scan_kind_of: ArtifactKind::Other
        hort-domain/src/ports/format_handler.rs
            FormatHandler::scan_kind: ArtifactKind::Other
        "#,
    },
    Decision {
        id: "provenance-capable",
        fact: "Which formats carry provenance a verifier can check.",
        owner: "The provenance verifier adapters, which each already answer it for themselves.",
        disposition: Remedy(
            "Provenance capability gets one definition, declared by the verifier \
                             and wired as a required parameter.",
        ),
        sites: r#"
        hort-app/src/provenance.rs
            TIER1_PROVENANCE_CAPABLE_FORMATS: lit:oci
        "#,
    },
    Decision {
        id: "metadata-url-subject",
        fact: "What a download URL recovered from upstream metadata is called when it is refused.",
        owner: "The caller that recovered the URL: the format's own pull path.",
        disposition: Remedy(
            "The subject becomes a clause the caller supplies, so the domain enum \
                             naming npm and PyPI goes.",
        ),
        sites: r#"
        hort-app/src/task_handlers/prefetch_ingest.rs
            npm_resolve_and_pull: MetadataUrlSubject::NpmTarballUrl
            pypi_per_distribution_fanout: MetadataUrlSubject::PypiFileUrl
        hort-domain/src/ports/format_handler.rs
            MetadataUrlSubject::refusal_clause: MetadataUrlSubject::{NpmTarballUrl PypiFileUrl}
        "#,
    },
    Decision {
        id: "field-effectivity",
        fact: "Which repository and upstream-mapping fields only one format's protocol consumes.",
        owner: "The protocol adapter that reads the field.",
        disposition: Remedy(
            "Field effectivity is derived from the protocol that needs the field \
                             instead of a hand-kept table.",
        ),
        sites: r#"
        hort-config/src/desired.rs
            NAME_PREFIX: const:NAME_PREFIX
            push_upstream_mapping_format_compatibility_errors: const:NAME_PREFIX
        hort-config/src/repository.rs
            validate_index_upstream_url: lit:{cargo proxy}
        "#,
    },
    Decision {
        id: "not-found-ttl",
        fact: "That only Maven's pull-through legs honour a per-mapping not-found cache TTL.",
        owner: "Each format's pull-through leg.",
        disposition: Remedy(
            "The not-found TTL becomes format-agnostic and the Maven-only \
                             rejection is deleted.",
        ),
        sites: r#"
        hort-config/src/desired.rs
            NOT_FOUND_TTL: const:NOT_FOUND_TTL
            push_upstream_mapping_format_compatibility_errors: const:NOT_FOUND_TTL
        "#,
    },
    Decision {
        id: "identity",
        fact: "Which format names a repository or a curation rule may declare.",
        owner: "The handler registry: a name is valid exactly when a handler is registered under \
                it.",
        disposition: Remedy(
            "Identity is held closed by the registry instead of by the enum and \
                             the hand-kept name lists.",
        ),
        sites: r#"
        hort-app/src/use_cases/apply_config_use_case/curation.rs
            build_curation_rule_from_spec: RepositoryFormat::Other lit:any
        hort-config/src/curation_rule.rs
            validate_curation_rule: RepositoryFormat::Other lit:{... any cargo docker maven npm
                pypi}
        hort-config/src/repository.rs
            validate_format_field: RepositoryFormat::Other lit:{... cargo docker maven npm pypi}
        hort-domain/src/entities/repository.rs
            KNOWN_FORMATS: RepositoryFormat::{Alpine Ansible Bazel Bower Buildx Cargo Chef
                Chocolatey Cocoapods Composer Conan Conda CondaNative Cran Debian Docker Generic
                Gitlfs Go Gradle Helm HelmOci Hex Huggingface Incus Jetbrains Lxc Maven Mlmodel Npm
                Nuget Oci Opentofu Opkg Oras P2 Pnpm Podman Poetry Powershell Protobuf Pub Puppet
                Pypi Rpm Rubygems Sbt Swift Terraform Vagrant Vscode WasmOci Yarn} lit:{alpine
                ansible bazel bower buildx cargo chef chocolatey cocoapods composer conan conda
                conda_native cran debian docker generic gitlfs go gradle helm helm_oci hex
                huggingface incus jetbrains lxc maven mlmodel npm nuget oci opentofu opkg oras p2
                pnpm podman poetry powershell protobuf pub puppet pypi rpm rubygems sbt swift
                terraform vagrant vscode wasm_oci yarn}
            RepositoryFormat::fmt: RepositoryFormat::{Alpine Ansible Bazel Bower Buildx Cargo Chef
                Chocolatey Cocoapods Composer Conan Conda CondaNative Cran Debian Docker Generic
                Gitlfs Go Gradle Helm HelmOci Hex Huggingface Incus Jetbrains Lxc Maven Mlmodel Npm
                Nuget Oci Opentofu Opkg Oras Other P2 Pnpm Podman Poetry Powershell Protobuf Pub
                Puppet Pypi Rpm Rubygems Sbt Swift Terraform Vagrant Vscode WasmOci Yarn}
                lit:{alpine ansible bazel bower buildx cargo chef chocolatey cocoapods composer
                conan conda conda_native cran debian docker gitlfs go gradle helm helm_oci
                huggingface incus jetbrains lxc maven mlmodel npm nuget oci opentofu opkg oras p2
                pnpm podman poetry powershell protobuf pub puppet pypi rpm rubygems sbt swift
                terraform vagrant vscode wasm_oci yarn}
            RepositoryFormat::from_str: RepositoryFormat::Other
        "#,
    },
    Decision {
        id: "virtual-serve",
        fact: "Which formats a virtual repository can serve.",
        owner: "The inbound crate that serves the format's virtual members.",
        disposition: Remedy(
            "The serving crates declare the virtual-capable set and it reaches \
                             the validator as a required parameter.",
        ),
        sites: r#"
        hort-config/src/repository.rs
            VIRTUAL_SERVE_SUPPORTED_FORMATS: RepositoryFormat::{Cargo Gradle Maven Npm Pypi}
            validate_virtual_type_shape: RepositoryFormat::Other
        "#,
    },
    Decision {
        id: "version-ordering",
        fact: "How each format orders its versions.",
        owner: "The format's own version grammar (semver, PEP 440, Maven's ComparableVersion).",
        disposition: Remedy(
            "The ordering trait moves into the domain and each implementation \
                             moves beside its format handler.",
        ),
        sites: r#"
        hort-app/src/use_cases/index_serve_filter.rs
            CargoSemverOrdering: type
            MAVEN_QUALIFIERS: "lit:" lit:{alpha beta milestone rc snapshot sp}
            MavenItem: type
            MavenItem::compare: MavenItem::{Int List Str}
            MavenItem::int_compare: MavenItem::{Int List Str} lit:0
            MavenItem::is_null: MavenItem::{Int List Str} lit:0
            MavenItem::list_compare: MavenItem::{Int List Str}
            MavenItem::parse: MavenItem::List
            MavenItem::str_compare: MavenItem::{Int List Str}
            MavenVersionOrdering: type
            NpmSemverOrdering: type
            ParsedNpmVersion: type
            ParsedNpmVersion::cmp: PrereleaseIdent::{Alphanumeric Numeric}
            ParsedNpmVersion::parse: PrereleaseIdent::{Alphanumeric Numeric}
            ParsedPep440Version::parse: Pep440LocalSegment::{Alphanumeric Numeric}
            maven_comparable_qualifier: fn const:MAVEN_QUALIFIERS
            maven_compare_qualifiers: fn
            maven_int_cmp: fn
            maven_list_vs_list: fn
            maven_normalize: fn MavenItem::List
            maven_parse_item: fn MavenItem::Int
            maven_parse_version: fn MavenItem::{Int List}
            maven_release_version_index: fn
            maven_string_item: fn MavenItem::Str
            maven_string_value: fn lit:{a b cr final ga m release}
            maven_strip_leading_zeros: fn
            ordering_for_format: RepositoryFormat::{Cargo Maven Npm Pypi}
            pep440_pop_pre: Pep440PreKind::{Alpha Beta Rc}
            pep440_postpredev_key: Pep440PreKind::{Alpha Beta Rc}
        "#,
    },
    Decision {
        id: "index-projection-key",
        fact: "Which cache keys hold a format's projected upstream index.",
        owner: "The inbound crate that writes the projection.",
        disposition: Remedy(
            "One projection-key member on the handler, used by the writer and the \
                             invalidator alike.",
        ),
        sites: r#"
        hort-app/src/use_cases/upstream_index_cache_invalidator.rs
            cargo_index_path_for: fn
            derive_cache_keys: RepositoryFormat::{Bower Cargo Conda Npm Pnpm Poetry Pypi Yarn}
            url_encode_npm_name: fn
        "#,
    },
    Decision {
        id: "prefetch-download-leg",
        fact: "How prefetch downloads one version of each format and checks it.",
        owner: "The format: how its upstream publishes a version's bytes and their checksum.",
        disposition: Remedy(
            "A prefetch download-leg member, specified first and then implemented \
                             for all four arms, replaces the per-format branch.",
        ),
        sites: r#"
        hort-app/src/task_handlers/prefetch_ingest.rs
            MAVEN_SIDECAR_PREFERENCE: lit:{sha1 sha256 sha512}
            PrefetchIngestHandler::run: RepositoryFormat::{Cargo Maven Npm Pypi}
            cargo_resolve_and_pull: fn
            content_type_for: RepositoryFormat::{Cargo Npm}
            maven_artifact_id: fn
            maven_parse_sidecar: fn
            maven_pull_one: fn lit:prefetch_leaf_pull_maven
            maven_resolve_and_pull: fn
            maven_strongest_sidecar: fn
            npm_resolve_and_pull: fn
            pypi_per_distribution_fanout: fn RepositoryFormat::Pypi lit:{filename
                prefetch_leaf_pull_pypi url urls}
        "#,
    },
    Decision {
        id: "prefetch-refusal",
        fact: "Which formats self-service prefetch refuses.",
        owner: "The format handler, through whether it offers version discovery.",
        disposition: Remedy(
            "The refusal is derived from the handler's version discovery instead \
                             of a comparison with OCI.",
        ),
        sites: r#"
        hort-app/src/use_cases/self_service_prefetch_use_case.rs
            SelfServicePrefetchUseCase::enqueue_self_service:
                PrefetchSelfServiceResult::OciUnsupported RepositoryFormat::Oci
        "#,
    },
    Decision {
        id: "decoder-reach",
        fact: "Which layer containers the scanner can open.",
        owner: "The Trivy adapter, whose own documentation calls this the scanner's measured \
                reach.",
        disposition: Remedy(
            "The decoder reach leaves the zero-I/O domain for the scanner's own \
                             declaration.",
        ),
        sites: r#"
        hort-domain/src/oci.rs
            DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE: const:DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE
            OCI_LAYER_TAR_GZIP_MEDIA_TYPE: const:OCI_LAYER_TAR_GZIP_MEDIA_TYPE
            OCI_LAYER_TAR_MEDIA_TYPE: const:OCI_LAYER_TAR_MEDIA_TYPE
            OCI_LAYER_TAR_ZSTD_MEDIA_TYPE: const:OCI_LAYER_TAR_ZSTD_MEDIA_TYPE
            layer_media_type_is_openable: const:{DOCKER_LAYER_TAR_GZIP_MEDIA_TYPE
                OCI_LAYER_TAR_GZIP_MEDIA_TYPE OCI_LAYER_TAR_MEDIA_TYPE
                OCI_LAYER_TAR_ZSTD_MEDIA_TYPE}
        "#,
    },
    Decision {
        id: "staging-session-key",
        fact: "Which stateful-upload sessions the staging orphan sweep can find, and under which \
               key.",
        owner: "The inbound crate that writes the session: OCI's upload session.",
        disposition: Unresolved(
            "This is a live defect: the sweep holds a copy of OCI's session \
                                 key that has drifted from the key the OCI inbound crate writes. \
                                 Does the fix make the key a value the writing crate exports and \
                                 the sweep imports, or only re-synchronise the copy and leave a \
                                 second format's sessions unswept?",
        ),
        sites: r#"
        hort-app/src/task_handlers/staging_sweep.rs
            FORMAT_OCI: const:FORMAT_OCI
            FORMAT_OCI_METRIC_LABEL: const:FORMAT_OCI_METRIC_LABEL
        "#,
    },
    Decision {
        id: "sidecar-metadata",
        fact: "Which artifacts carry a sidecar metadata blob, how it is extracted, and how \
               missing ones are backfilled.",
        owner: "The format handler.",
        disposition: Unresolved(
            "Core ingest decides by a `.whl` suffix and reads through a \
                                 PyPI-named port member. Does this become a format-neutral \
                                 sidecar-metadata member of the contract, and do the backfill \
                                 task, its edge kind and its metric label move with it?",
        ),
        sites: r#"
        hort-app/src/metrics.rs
            IngestResult::as_str: IngestResult::WheelMetadataExtractFailed
                lit:wheel_metadata_extract_failed
        hort-app/src/task_handlers/wheel_metadata_backfill.rs
            <module>: module:wheel_metadata_backfill
            WHEEL_METADATA_KIND: const:WHEEL_METADATA_KIND
            WHEEL_METADATA_SKIPPED_KIND: const:WHEEL_METADATA_SKIPPED_KIND
            WheelMetadataBackfillHandler: type
            WheelMetadataBackfillHandler::extract_and_persist: call:extract_wheel_metadata_bytes
                ExtractOutcome::{Extracted SkippedTransient} RepositoryFormat::Pypi
            WheelMetadataBackfillHandler::kind: lit:wheel-metadata-backfill
            WheelMetadataBackfillHandler::run: ExtractOutcome::{Extracted SkippedStructural
                SkippedTransient}
            WheelMetadataBackfillHandler::write_skip_marker: ExtractOutcome::{SkippedStructural
                SkippedTransient}
        hort-app/src/use_cases/ingest_use_case.rs
            IngestUseCase::extract_wheel_metadata_edge: call:extract_wheel_metadata_bytes fn
                IngestResult::WheelMetadataExtractFailed lit:{.whl wheel_metadata}
        hort-app/src/use_cases/wheel_metadata_use_case.rs
            <module>: module:wheel_metadata_use_case
            WheelMetadataServeOutcome: type
            WheelMetadataServeOutcome::fmt: WheelMetadataServeOutcome::{Available NonServable}
            WheelMetadataUseCase: type
            WheelMetadataUseCase::<impl>: lit:wheel_metadata
            WheelMetadataUseCase::serve: WheelMetadataServeOutcome::{Available NonServable}
                lit:wheel_metadata
        hort-domain/src/ports/format_handler.rs
            FormatHandler: member:extract_wheel_metadata_bytes
        "#,
    },
    Decision {
        id: "per-version-payload",
        fact: "The per-format shape of a version payload the index-serving layer builds.",
        owner: "The format crate's index builder.",
        disposition: Unresolved(
            "The payload types live in hort-app because hort-app cannot \
                                 depend on the format crates. Does the index builder move behind \
                                 a port the format implements, or is a closed per-format payload \
                                 sum accepted as the serving layer's own vocabulary?",
        ),
        sites: r#"
        hort-app/src/use_cases/index_serve.rs
            CargoVersionPayload: type
            MavenSnapshotArtifact: type
            MavenVersionPayload: type
            NpmVersionPayload: type
            PypiVersionFile: type
            PypiVersionPayload: type
        "#,
    },
    Decision {
        id: "per-format-keyspaces",
        fact: "The ephemeral-store key prefixes each format's projection and checksum caches \
               write.",
        owner: "The crate that writes the keys.",
        disposition: Unresolved(
            "The registry re-types prefixes the writing crates own, and its \
                                 guard checks write sites only. Does each writing crate export \
                                 its prefix as a value the registry imports, and does the guard \
                                 then check the readers too?",
        ),
        sites: r#"
        hort-app/src/ephemeral_keyspace.rs
            KEYSPACE_REGISTRY: lit:{cargo_index_config: cargo_index_proj: mavensum:
                npm_packument_proj: pypi_simple_proj:}
        "#,
    },
    Decision {
        id: "task-kind-classification",
        fact: "Per task kind: whether it is known, admin-invocable, destructive or requeued on \
               lease expiry, and which tier runs it.",
        owner: "The task handler that defines the kind.",
        disposition: Unresolved(
            "Adding a kind here is both 'task kinds plus the jobs.kind \
                                 migration', which the design calls additive, and 'a name added \
                                 to a maintained list', which it forbids. Which is it, and if the \
                                 second, does the classification move onto the task handler?",
        ),
        sites: r#"
        hort-app/src/task_dispatcher.rs
            TaskDispatcher::append_failure_audit: const:ADMIN_INVOKABLE_TASK_KINDS
        hort-app/src/use_cases/task_use_case.rs
            TaskUseCase::enqueue: const:ADMIN_INVOKABLE_TASK_KINDS
        hort-domain/src/events/authorization_events.rs
            ADMIN_INVOKABLE_TASK_KINDS: lit:{advisory-watch-tick api-token-retention-sweep
                cron-rescan-tick eventstore-archive eventstore-checkpoint jobs-row-retention-sweep
                noop oci-membership-edge-backfill policy-reevaluation prefetch prefetch-dependencies
                prefetch-row-retention-sweep prefetch-tick provenance-verify
                quarantine-release-sweep replay-seen-prune retention-evaluate retention-purge
                scan-row-retention-sweep scanner-registry-prune seed-import service-account-rotation
                staging-sweep wheel-metadata-backfill}
            DESTROY_CONTENT_TASK_KINDS: lit:{retention-evaluate retention-purge}
            DESTROY_RECORD_TASK_KINDS: lit:eventstore-archive
            DESTRUCTIVE_TASK_KINDS: lit:{eventstore-archive retention-evaluate retention-purge}
            EVENT_TASK_KINDS: lit:{advisory-watch-tick api-token-retention-sweep cron-rescan-tick
                eventstore-archive eventstore-checkpoint jobs-row-retention-sweep noop
                oci-index-child-ingest oci-membership-edge-backfill policy-reevaluation prefetch
                prefetch-dependencies prefetch-row-retention-sweep prefetch-tick provenance-verify
                quarantine-release-sweep replay-seen-prune retention-evaluate retention-purge scan
                scan-row-retention-sweep scanner-registry-prune seed-import service-account-rotation
                staging-sweep verify-event-chain wheel-metadata-backfill}
            TaskFailed::validate: const:ADMIN_INVOKABLE_TASK_KINDS
            TaskInvoked::validate: const:ADMIN_INVOKABLE_TASK_KINDS
            destructive_task_kind_authority: const:{DESTROY_CONTENT_TASK_KINDS
                DESTROY_RECORD_TASK_KINDS}
            task_invocation_destructive_authority: const:RETENTION_EVALUATE_TASK_KIND
            task_invocation_repository_scope: const:{RETENTION_EVALUATE_REPOSITORY_SCOPE_KEY
                RETENTION_EVALUATE_TASK_KIND}
        hort-domain/src/ports/jobs_repository.rs
            NO_REQUEUE_ON_LEASE_EXPIRY_KINDS: lit:{eventstore-archive eventstore-checkpoint
                retention-evaluate retention-purge seed-import service-account-rotation
                verify-event-chain}
            REQUEUE_ON_LEASE_EXPIRY_KINDS: lit:{advisory-watch-tick api-token-retention-sweep
                cron-rescan-tick jobs-row-retention-sweep noop oci-index-child-ingest
                oci-membership-edge-backfill policy-reevaluation prefetch prefetch-dependencies
                prefetch-row-retention-sweep prefetch-tick provenance-verify
                quarantine-release-sweep replay-seen-prune scan scan-row-retention-sweep
                scanner-registry-prune staging-sweep wheel-metadata-backfill}
        hort-domain/src/types/task_tier.rs
            TaskTier::classify: const:{KIND_PREFETCH_DEPENDENCIES KIND_QUARANTINE_RELEASE_SWEEP}
            low_volume_offset: const:{KIND_PROVENANCE_VERIFY KIND_SCAN KIND_SEED_IMPORT}
        "#,
    },
    Decision {
        id: "refusal-reported-as-oci",
        fact: "How a format without version discovery is reported to the client and in the \
               metrics.",
        owner: "The refusal derivation that replaces the comparison with OCI.",
        disposition: Unresolved(
            "Every such refusal is reported as OCI, in the message and in the \
                                 metric label. Does the change that derives the refusal also \
                                 rename what it reports?",
        ),
        sites: r#"
        hort-app/src/metrics.rs
            DiscoveryResult::as_str: DiscoveryResult::OciUnsupported lit:oci_unsupported
            PrefetchSelfServiceResult::as_str: PrefetchSelfServiceResult::OciUnsupported
                lit:oci_unsupported
        hort-app/src/use_cases/discovery_use_case.rs
            DiscoveryUseCase::list_versions: DiscoveryResult::OciUnsupported
            OCI_UNSUPPORTED_MESSAGE: const:OCI_UNSUPPORTED_MESSAGE
        hort-app/src/use_cases/self_service_prefetch_use_case.rs
            OCI_UNSUPPORTED_MESSAGE: const:OCI_UNSUPPORTED_MESSAGE
        "#,
    },
    Decision {
        id: "upstream-verification",
        fact: "What counts as upstream verification: a whole-byte digest in SHA-1, SHA-256 or \
               SHA-512, delivered protocol-native or upstream-published.",
        owner: "The format's protocol: what its upstream publishes.",
        disposition: Unresolved(
            "The contract does not open this decision, so a format whose \
                                 upstream publishes another kind of proof cannot proxy. Is that a \
                                 stated exclusion under ADR 0006, or a gate the contract has to \
                                 open?",
        ),
        sites: r#"
        hort-app/src/task_handlers/oci_index_child_ingest.rs
            OciIndexChildIngestHandler::ingest_child: VerifiedIngestRequest::ProtocolNative
            OciIndexChildIngestHandler::warm_child_blobs: VerifiedIngestRequest::ProtocolNative
        hort-app/src/task_handlers/prefetch_ingest.rs
            MAVEN_SIDECAR_PREFERENCE: HashAlgorithm::{Sha1 Sha256 Sha512}
            fetch_and_ingest_one: VerifiedIngestRequest::UpstreamPublished
            maven_pull_one: VerifiedIngestRequest::UpstreamPublished
            pypi_per_distribution_fanout: VerifiedIngestRequest::UpstreamPublished
        hort-app/src/use_cases/ingest_use_case.rs
            IngestUseCase::ingest_verified: HashAlgorithm::{Sha1 Sha256 Sha512}
                VerifiedIngestRequest::{ProtocolNative UpstreamPublished}
            IngestUseCase::ingest_verified_sha1: HashAlgorithm::Sha1
            IngestUseCase::ingest_verified_sha512: HashAlgorithm::Sha512
            IngestUseCase::verify_declared_sha256: HashAlgorithm::Sha256
            IngestUseCase::verify_sha1_upstream: HashAlgorithm::Sha1
            IngestUseCase::verify_sha512_upstream: HashAlgorithm::Sha512
        hort-domain/src/types/checksum.rs
            HashAlgorithm::hex_len: HashAlgorithm::{Sha1 Sha256 Sha512}
            HashAlgorithm::may_name_content_across_origins: HashAlgorithm::{Sha1 Sha256 Sha512}
        "#,
    },
    Decision {
        id: "provenance-carriage",
        fact: "How a format's attestations travel: OCI referrers, the simplesigning and \
               sigstore-bundle media types, and the subject edge.",
        owner: "The format whose protocol carries the attestation, today OCI.",
        disposition: Unresolved(
            "Making provenance capability one definition leaves how \
                                 attestations are carried in hort-domain and hort-app. Is \
                                 carriage part of the capability declaration, or part of the \
                                 composition exclusion?",
        ),
        sites: r#"
        hort-app/src/use_cases/ingest_use_case.rs
            IngestUseCase::ingest_signature_manifest: fn
        hort-app/src/use_cases/provenance_cascade.rs
            ProvenanceCascade::try_clear_from_signature_manifest: fn
        hort-app/src/use_cases/provenance_orchestration.rs
            OCI_SUBJECT_KIND: const:OCI_SUBJECT_KIND
            ProvenanceOrchestrationUseCase::commit_referrer_manifest: fn
                lit:{application/vnd.oci.image.manifest.v1+json primary_content}
            ProvenanceOrchestrationUseCase::fetch_and_land_upstream_referrers:
                const:{COSIGN_SIMPLESIGNING_MEDIA_TYPE SIGSTORE_BUNDLE_MEDIA_TYPE}
            ProvenanceOrchestrationUseCase::land_one_referrer: const:OCI_SUBJECT_KIND
            proxy_subject_metadata: const:{DOCKER_MANIFEST_LIST_MEDIA_TYPE
                OCI_IMAGE_INDEX_MEDIA_TYPE} lit:{annotations artifactType config_media_type
                mediaType}
        hort-domain/src/oci.rs
            SignatureCarriage::accepts: SignatureCarriage::{SigstoreBundle Simplesigning}
            SignatureCarriage::media_type: SignatureCarriage::{SigstoreBundle Simplesigning}
            SignatureCarriage::of_media_type: SignatureCarriage::{SigstoreBundle Simplesigning}
                const:{COSIGN_SIMPLESIGNING_MEDIA_TYPE SIGSTORE_BUNDLE_MEDIA_TYPE}
            is_pure_sigstore_bundle: const:SIGSTORE_BUNDLE_MEDIA_TYPE
            is_pure_simplesigning: const:COSIGN_SIMPLESIGNING_MEDIA_TYPE
            sigstore_bundle_layers: const:SIGSTORE_BUNDLE_MEDIA_TYPE
            simplesigning_signature_layers: const:{COSIGN_SIGNATURE_ANNOTATION
                COSIGN_SIMPLESIGNING_MEDIA_TYPE}
        hort-domain/src/provenance_bundle.rs
            <module>: lit:docker-manifest-digest
            SimplesigningImage: type
        "#,
    },
    Decision {
        id: "composition",
        fact: "That OCI is the format whose artifacts are composed before they are assessed, and \
               everything that follows from it: the composite scan, layer roles, constituent \
               acquisition, the deliverability closure and the edge kinds that spell it, \
               index-child ingest, the membership backfill, and the OCI manifest and path \
               vocabulary they share.",
        owner: "The composing format.",
        disposition: Exclusion(
            "Which part a row plays in a composition is answered through the \
                                format's composite capability, and only OCI implements it — a \
                                fact the format crate pins. What remains here is the machinery \
                                that assembles and assesses a composition, which ADR 0064's \
                                2026-12-05 amendment keeps in OCI's implementation on purpose: \
                                an interface fitted to one example is fitted to that example's \
                                accidents, so the contract excludes it until a second composing \
                                format gives it a second shape.",
        ),
        sites: r#"
        hort-app/src/lint/static_validate.rs
            LinterRule::metric_rule: LinterRule::OciRepositoryRequiresScanBackends
            RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS:
                const:RULE_OCI_REPOSITORY_REQUIRES_SCAN_BACKENDS
            collect_oci_scan_waiver: fn LinterRule::OciRepositoryRequiresScanBackends
        hort-app/src/task_handlers/oci_index_child_ingest.rs
            <module>: module:oci_index_child_ingest
            ChildOutcome::as_str: ChildOutcome::{AlreadyPresent HardFailure Ingested
                IngestedDepthCapped RepositoryMissing UnparseableManifest UpstreamMappingMissing
                UpstreamNotFound} lit:unparseable_manifest
            ChildOutcome::is_error: ChildOutcome::HardFailure
            DOCKER_MANIFEST_V2_MEDIA_TYPE: const:DOCKER_MANIFEST_V2_MEDIA_TYPE
            OCI_IMAGE_MANIFEST_MEDIA_TYPE: const:OCI_IMAGE_MANIFEST_MEDIA_TYPE
            OCI_INDEX_CHILD_INGEST_KIND: const:OCI_INDEX_CHILD_INGEST_KIND
            OCI_INDEX_MEMBER_KIND: const:OCI_INDEX_MEMBER_KIND
            OciIndexChildIngestHandler: type
            OciIndexChildIngestHandler::derive_claims: call:extract_oci_manifest_blob_refs
                ManifestBlobRole::{Config Layer}
            OciIndexChildIngestHandler::ingest_child: ChildOutcome::{AlreadyPresent HardFailure
                Ingested IngestedDepthCapped RepositoryMissing UnparseableManifest
                UpstreamMappingMissing UpstreamNotFound} OciArtifactRole::Manifest
                lit:{oci_index_child_ingest oci_media_type oci_source oci_upstream_name
                oci_upstream_url}
            OciIndexChildIngestHandler::warm_child_blobs: OciArtifactRole::Blob
                lit:{oci_index_child_ingest oci_source oci_upstream_name oci_upstream_url}
            OciIndexChildIngestParams: type
            blob_targets: const:{OCI_CONFIG_KIND OCI_LAYER_KIND}
            child_blob_coords: OciArtifactRole::Blob RepositoryFormat::Oci
            child_manifest_coords: fn OciArtifactRole::Manifest RepositoryFormat::Oci
            find_oci_artifact: fn
            manifest_accept: fn const:{DOCKER_MANIFEST_LIST_MEDIA_TYPE DOCKER_MANIFEST_V2_MEDIA_TYPE
                OCI_IMAGE_INDEX_MEDIA_TYPE OCI_IMAGE_MANIFEST_MEDIA_TYPE}
            oci_digest_ref: fn
        hort-app/src/task_handlers/oci_membership_edge_backfill.rs
            <module>: module:oci_membership_edge_backfill
            OCI_CONFIG_KIND: const:OCI_CONFIG_KIND
            OCI_LAYER_KIND: const:OCI_LAYER_KIND
            OCI_MEMBERSHIP_SKIPPED_KIND: const:OCI_MEMBERSHIP_SKIPPED_KIND
            OciMembershipEdgeBackfillHandler: type
            OciMembershipEdgeBackfillHandler::kind: lit:oci-membership-edge-backfill
            OciMembershipEdgeBackfillHandler::read_manifest_bytes: fn
            OciMembershipEdgeBackfillHandler::repair: call:extract_oci_manifest_blob_refs
                ManifestBlobRole::{Config Layer} RepairOutcome::{Repaired SkippedTransient}
                RepositoryFormat::Oci
            OciMembershipEdgeBackfillHandler::run: RepairOutcome::{Repaired SkippedStructural
                SkippedTransient}
            OciMembershipEdgeBackfillHandler::write_skip_marker: RepairOutcome::{SkippedStructural
                SkippedTransient}
        hort-app/src/use_cases/apply_config_use_case.rs
            PRE_WRITE_REJECT_ROWS: LinterRule::OciRepositoryRequiresScanBackends
        hort-app/src/use_cases/composite_scan.rs
            CompositeScan::run: LayerRole::Unknown ScanUnit::Image
            classify_config_refusal: ConfigRefusal::{DiffIdArity NotParseable RootfsNotLayers
                UnsupportedLayer}
            classify_manifest_refusal: fn ManifestRefusal::{MalformedDescriptor NoLayers
                NonFilesystemLayer NotAnImage NotParseable TooManyDescriptors}
        hort-app/src/use_cases/constituent_acquisition.rs
            AcquisitionRun::acquire_config: ImageDescriptorSlot::Config
            AcquisitionRun::acquire_layers: ImageDescriptorSlot::Layer
            classify_upstream_failure: UpstreamErrorKind::{ManifestTooLarge VersionObjectTooLarge}
        hort-app/src/use_cases/layer_role_resolution.rs
            OCI_LAYER_EDGE_KIND: const:OCI_LAYER_EDGE_KIND
            manifest_declares_image_layer: fn ConfigRefusal::{DiffIdArity NotParseable
                RootfsNotLayers UnsupportedLayer} Declaration::{ImageLayer NotAnImageLayer
                Unresolved}
            resolve_layer_role: Declaration::{ImageLayer NotAnImageLayer Unresolved}
                LayerRole::{ImageLayer NotAnImageLayer Unknown}
        hort-app/src/use_cases/manifest_deliverability.rs
            <module>: module:manifest_deliverability
            ManifestDeliverability: type
            ManifestDeliverabilityUseCase: type
            ManifestDeliverabilityUseCase::closure: NodeConstituents::{Blobs IndexChildren}
            ManifestDeliverabilityUseCase::resolve_over: ManifestDeliverability::{Deliverable
                TerminalConstituent}
            node_constituents: NodeConstituents::{Blobs IndexChildren}
        hort-app/src/use_cases/oci_index_child_enqueue.rs
            <module>: module:oci_index_child_enqueue
            OciIndexChildEnqueueUseCase: type
        hort-app/src/use_cases/referenced_descendant.rs
            PARENT_GATE_BLOB_KINDS: lit:{oci_config oci_layer}
            SELF_REFERENTIAL_KINDS: lit:{metadata_blob primary_content}
            has_released_referencing_parent: const:SELF_REFERENTIAL_KINDS
            is_parent_gated_blob_constituent_kinds: const:{PARENT_GATE_BLOB_KINDS
                SELF_REFERENTIAL_KINDS}
            is_referenced_tree_descendant: const:SELF_REFERENTIAL_KINDS
        hort-app/src/use_cases/scan_orchestration.rs
            ScanOrchestrationUseCase::run_scan: ScanUnit::Blob
        hort-domain/src/oci.rs
            <module>: module:oci
            DOCKER_MANIFEST_LIST_MEDIA_TYPE: const:DOCKER_MANIFEST_LIST_MEDIA_TYPE
            DOCKER_MANIFEST_V2_MEDIA_TYPE: const:DOCKER_MANIFEST_V2_MEDIA_TYPE
            DescriptorProblem::is_well_formed_but_unsupported:
                DescriptorProblem::UnsupportedAlgorithm
            ImageBudget: type
            ImageBudget::max_manifest_blob_references: fn
            ImageDescriptorSlot: type
            ImageDescriptorSlot::fmt: ImageDescriptorSlot::{Config Layer}
            ImageLayout: type
            ImageLayoutLayer: type
            ManifestBlobRef: type
            ManifestBlobRole: type
            ManifestNomination: type
            ManifestNomination::complete_with_config: ConfigRefusal::{DiffIdArity NotParseable
                RootfsNotLayers UnsupportedLayer} const:ROOTFS_TYPE_LAYERS
            ManifestRefusal: type
            OCI_BLOB_PATH_PREFIX: const:OCI_BLOB_PATH_PREFIX
            OCI_IMAGE_INDEX_MEDIA_TYPE: const:OCI_IMAGE_INDEX_MEDIA_TYPE
            OCI_IMAGE_MANIFEST_MEDIA_TYPE: const:OCI_IMAGE_MANIFEST_MEDIA_TYPE
            OCI_MANIFEST_PATH_PREFIX: const:OCI_MANIFEST_PATH_PREFIX
            OciArtifactRole: type
            OciArtifactRole::prefix: OciArtifactRole::{Blob Manifest}
            OciBlobDescriptor: type
            OciConfigRootfs: type
            OciImageConfigRootfs: type
            OciImageIndex: type
            OciIndexChild: type
            OciLayer: type
            OciManifest: type
            OciManifestBlobRefs: type
            OciManifestDeclaredCost: type
            OciManifestSubject: type
            OciSizedDescriptor: type
            OciStrictDescriptor: type
            OciStrictManifest: type
            ParsedOciArtifactPath: type
            declared_media_type: lit:mediaType
            is_childless_image_index: fn lit:{config layers manifests}
            is_image_index: fn
            is_image_manifest_media_type: fn const:{DOCKER_MANIFEST_V2_MEDIA_TYPE
                OCI_IMAGE_MANIFEST_MEDIA_TYPE}
            is_index_media_type: const:{DOCKER_MANIFEST_LIST_MEDIA_TYPE OCI_IMAGE_INDEX_MEDIA_TYPE}
            layer_media_type_is_non_filesystem_payload: const:{COSIGN_SIMPLESIGNING_MEDIA_TYPE
                CYCLONEDX_JSON_MEDIA_TYPE IN_TOTO_STATEMENT_MEDIA_TYPE SIGSTORE_BUNDLE_MEDIA_TYPE
                SPDX_JSON_MEDIA_TYPE}
            manifest_blob_digests: fn
            manifest_blob_refs: fn ManifestBlobRole::{Config Layer}
            manifest_subject_digest: fn
            oci_artifact_path: fn
            parse_oci_artifact_path: fn OciArtifactRole::{Blob Manifest} const:{OCI_BLOB_PATH_PREFIX
                OCI_MANIFEST_PATH_PREFIX}
            refuse_manifest_past_assessment_budget: fn AdmissionRefusal::{DeclaredBytes
                TooManyBlobReferences UnreadableDeclaredSize} ImageDescriptorSlot::{Config Layer}
            stored_manifest_media_type: fn
            strict_manifest_nomination: fn DescriptorProblem::{Missing MissingMediaType}
                ImageDescriptorSlot::{Config Layer} ManifestRefusal::{MalformedDescriptor NoLayers
                NonFilesystemLayer NotAnImage NotParseable TooManyDescriptors}
                const:{DOCKER_MANIFEST_LIST_MEDIA_TYPE OCI_IMAGE_INDEX_MEDIA_TYPE}
            strict_sha256_digest: DescriptorProblem::{MalformedDigest MalformedSha256 MissingDigest
                NoAlgorithmPrefix UnsupportedAlgorithm} lit:sha256
            valid_oci_path_name: fn
        hort-domain/src/ports/format_handler.rs
            FormatHandler: member:extract_oci_manifest_blob_refs
        hort-domain/src/ports/list_deliverability.rs
            CLOSURE_EDGE_KINDS: lit:{oci_config oci_index_member oci_layer}
        hort-domain/src/ports/scanner.rs
            ComposedImage: type
            ComposedImage::manifest: fn
            ComposedImage::manifest_media_type: fn
            LayerRole::as_str: LayerRole::{ImageLayer NotAnImageLayer Unknown} lit:{image_layer
                not_an_image_layer}
            LayerRole::permits_rootfs_materialisation: LayerRole::{ImageLayer NotAnImageLayer
                Unknown}
            ScanUnit::subject_hash: ScanUnit::{Blob Image}
        "#,
    },
    Decision {
        id: "format-contract",
        fact: "A member of the format contract.",
        owner: "Each format handler, through its own implementation.",
        disposition: NotAGate(
            "This is the shape ADR 0069 asks for: the format answers, and no \
                               other format's answer changes when it does.",
        ),
        sites: r#"
        hort-domain/src/ports/format_handler.rs
            CompositeFormat: member:composition_kind member:is_constituent_kind
            FormatHandler: member:build_artifact_logical_path member:classify_group_member
                member:collision_key member:composite_format member:extract_metadata_summary
                member:extract_sbom
                member:format_key member:is_provenance_constituent
                member:metadata_expected_max_bytes member:metadata_strategy member:normalize_name
                member:parse_download_path member:parse_upstream_checksum
                member:payload_contains_components member:payload_sbom
                member:protocol_native_integrity member:resolve_mutable_version member:scan_kind
                member:upstream_checksum_metadata_path member:version_discovery
            PayloadSbom: member:extract_sbom_from_payload
            VersionDiscovery: member:compose_download_url_from_config member:download_config_path
                member:extract_dependency_specs member:extract_upstream_versions
                member:path_carries_dependency_specs member:resolve_download_url_from_metadata
                member:resolve_range_max member:upstream_metadata_accept
                member:upstream_metadata_path
        "#,
    },
    Decision {
        id: "upstream-proxy-contract",
        fact: "The manifest-fetch shape of the upstream proxy port.",
        owner: "The upstream proxy adapter.",
        disposition: NotAGate(
            "A port member a protocol answers through its adapter. A new fetch \
                               shape is a change to the contract, not a row a format adds.",
        ),
        sites: r#"
        hort-domain/src/ports/upstream_proxy.rs
            ManifestFetch: type
            ManifestFetchOutcome: type
        "#,
    },
    Decision {
        id: "artifact-kind-label",
        fact: "The log and metric spelling of an artifact kind.",
        owner: "The artifact kind itself.",
        disposition: NotAGate("Self-description; it decides nothing."),
        sites: r#"
        hort-domain/src/types/artifact_kind.rs
            ArtifactKind::as_str: ArtifactKind::{CargoCrate MavenJar MavenPom NpmTarball OciBlob
                OciManifest Other PySdist PyWheel} lit:{cargo_crate maven_jar maven_pom npm_tarball
                oci_blob oci_manifest py_sdist py_wheel}
        "#,
    },
    Decision {
        id: "group-member-role",
        fact: "The metric label of a multi-file artifact's member role.",
        owner: "The format handler that declares the role.",
        disposition: NotAGate(
            "Re-derived: a closed metric-label enum, the shape ADR 0017 \
                               accepts, with a fall-through. A role no row names reads as \
                               `other`, so a new format's roles change no other format's label; \
                               adding rows is a registration step, not a gate.",
        ),
        sites: r#"
        hort-app/src/metrics.rs
            GroupMemberRole::as_str: GroupMemberRole::{Changes Config Deb Dsc Info Jar Javadoc Layer
                Manifest Md5 Mod Module Orig Other Pom Sha256 Signature Sources Zip} lit:{jar
                manifest pom}
            GroupMemberRole::classify: GroupMemberRole::{Changes Config Deb Dsc Info Jar Javadoc
                Layer Manifest Md5 Mod Module Orig Other Pom Sha256 Signature Sources Zip}
                lit:{changes config deb dsc info jar javadoc layer manifest md5 mod module orig pom
                sha256 signature sources zip}
        "#,
    },
    Decision {
        id: "fetch-class-labels",
        fact: "The error classes of oversized upstream bodies, and their negative-cache TTL.",
        owner: "The storage backstop that caps each fetch class.",
        disposition: NotAGate(
            "The classes are fetch kinds with separately configured byte caps, \
                               not formats: any format's metadata or manifest fetch can raise \
                               them.",
        ),
        sites: r#"
        hort-app/src/metrics.rs
            DiscoveryResult::from_upstream_error_kind: UpstreamErrorKind::{ManifestTooLarge
                VersionObjectTooLarge}
            PrefetchSelfServiceResult::from_upstream_error_kind:
                UpstreamErrorKind::{ManifestTooLarge VersionObjectTooLarge}
            UpstreamErrorKind::as_str: UpstreamErrorKind::{ManifestTooLarge VersionObjectTooLarge}
                lit:manifest_too_large
            UpstreamErrorKind::from_domain_error: FetchClass::{Manifest Metadata}
                UpstreamErrorKind::{ManifestTooLarge VersionObjectTooLarge} lit:{manifest_too_large
                metadata_too_large version_object_too_large}
            emit_upstream_version_object_too_large: UpstreamErrorKind::VersionObjectTooLarge
        hort-app/src/pull_dedup.rs
            ttl_for: UpstreamErrorKind::{ManifestTooLarge VersionObjectTooLarge}
        hort-domain/src/error.rs
            FetchClass::fmt: FetchClass::{Manifest Metadata} lit:manifest
        "#,
    },
    Decision {
        id: "oci-token-protocol",
        fact: "OCI's registry-token protocol: scopes, grants and results, and the JWT signer the \
               CLI session reuses.",
        owner: "The OCI inbound crate that serves the token endpoint.",
        disposition: NotAGate(
            "Reached only from the OCI token endpoint, and its signer from the \
                               CLI session: no other format's path passes through it, so no \
                               format's answer can change another's. That it lives in hort-app \
                               and not beside the OCI crate is a placement question under ADR \
                               0069 D2, not a gate.",
        ),
        sites: r#"
        hort-app/src/cli_session_signing.rs
            CliSessionTokenSigner::verify: VerificationError::{Expired InvalidAudience
                InvalidSignature Malformed}
        hort-app/src/oci_token_signing.rs
            <module>: module:oci_token_signing
            OciAccessClaims: type
            OciTokenSigningKey: type
            OciTokenSigningKey::fmt: lit:OciTokenSigningKey
            OciTokenSigningKey::from_pem: KeyParseError::{ActiveParse PrevParse}
            OciTokenSigningKey::mint_claims: SigningError::{Encode EncodeKey}
            OciTokenSigningKey::verify_claims: VerificationError::Malformed
            map_jwt_error: VerificationError::{Expired InvalidAudience InvalidSignature Malformed}
        hort-app/src/use_cases/oci_token_exchange_use_case.rs
            <module>: module:oci_token_exchange_use_case
            GrantedActions::actions: GrantedActions::{Nothing OnRepo}
            GrantedActions::empty: GrantedActions::Nothing
            OciAnonymousTokenRequest: type
            OciTokenExchangeConfig: type
            OciTokenExchangeError: type
            OciTokenExchangeRequest: type
            OciTokenExchangeResponse: type
            OciTokenExchangeUseCase: type
            OciTokenExchangeUseCase::evaluate_scope: GrantedActions::{Nothing OnRepo}
                OciTokenExchangeError::Infrastructure ResourceType::{Registry Repository}
            OciTokenExchangeUseCase::exchange: GrantedActions::OnRepo ResultLabel::{FullGrant
                InvalidCredential NoGrant PartialGrant} VerifyResultLabel::{Denied Ok}
            OciTokenExchangeUseCase::exchange_anonymous: ResourceType::{Registry Repository}
                ResultLabel::{FullGrant NoGrant} ScopeAction::Pull VerifyResultLabel::{Denied Ok}
            OciTokenExchangeUseCase::validate_service_and_parse_scopes:
                OciTokenExchangeError::{InvalidScope ServiceMismatch TooManyScopes}
                ResultLabel::InvalidScope VerifyResultLabel::{Denied ServiceMismatch}
                lit:oci_v2_auth_denied
            OciTokenExchangeUseCase::verify_inbound: OciVerifyOutcome::{NotOurToken Rejected
                Verified} OciVerifyRejection::{Expired InvalidAudience MissingResourceScope}
                VerificationError::{Expired InvalidAudience InvalidSignature Malformed}
                VerifyResultLabel::{Denied Ok} lit:oci_bearer_rejected
            OciVerifyOutcome: type
            OciVerifyRejection: type
            RESULT_METRIC: const:RESULT_METRIC
            ResourceType::wire_str: ResourceType::{Registry Repository}
            ResultLabel::wire: ResultLabel::{FullGrant InvalidCredential InvalidScope NoGrant
                PartialGrant}
            SCOPE_ACTIONS_METRIC: const:SCOPE_ACTIONS_METRIC
            ScopeAction::from_wire: ScopeAction::{Delete Pull Push} lit:{delete pull push}
            ScopeAction::required_permission: ScopeAction::{Delete Pull Push}
            ScopeAction::wire_str: ScopeAction::{Delete Pull Push}
            VERIFY_METRIC: const:VERIFY_METRIC
            VerifyResultLabel::wire: VerifyResultLabel::{Denied Ok ServiceMismatch}
            map_pat_error: OciTokenExchangeError::{Infrastructure InvalidCredential}
            parse_scope: "lit:*" ResourceType::{Registry Repository} ScopeAction::{Delete Pull Push}
                lit:{catalog delete pull push registry repository}
        "#,
    },
    Decision {
        id: "dist-tag-trigger",
        fact: "The `on_dist_tag_move` prefetch trigger.",
        owner: "The prefetch trigger use case.",
        disposition: NotAGate(
            "Re-derived: the name is npm's, but the consumer acts on the \
                               upstream `latest` reference the same way for every format that \
                               calls it, and the one format left out is left out where it would \
                               call in, not here.",
        ),
        sites: r#"
        hort-app/src/use_cases/prefetch_trigger.rs
            fire_hot_path_trigger: PrefetchTrigger::OnDistTagMove
        hort-domain/src/entities/repository.rs
            PrefetchTrigger::fmt: PrefetchTrigger::OnDistTagMove
            PrefetchTrigger::from_str: PrefetchTrigger::OnDistTagMove lit:{on_dist_tag_move
                scheduled transitive_deps}
            PrefetchTrigger::requires_version_discovery: PrefetchTrigger::OnDistTagMove
        "#,
    },
    Decision {
        id: "other-sentinel",
        fact: "A placeholder format on coordinates built only for the exclusion filter.",
        owner: "The policy evaluator.",
        disposition: NotAGate(
            "Re-derived: the exclusion filter matches on the coordinate's name \
                               and never reads its format, so the sentinel decides nothing.",
        ),
        sites: r#"
        hort-domain/src/policy/promotion.rs
            evaluate_promotion: RepositoryFormat::Other
        hort-domain/src/policy/re_evaluation.rs
            decide_rejected_transition: RepositoryFormat::Other
        "#,
    },
    Decision {
        id: "generic-absent-row",
        fact: "The format assumed when the repository row is absent.",
        owner: "The use case reading the repository.",
        disposition: NotAGate(
            "An absent row has no format. `Generic` has no handler, so the \
                               artifact gets the default kind and only any-format rules match it; \
                               no named format is chosen.",
        ),
        sites: r#"
        hort-app/src/use_cases/curation_use_case.rs
            CurationUseCase::reevaluate: RepositoryFormat::Generic
        hort-app/src/use_cases/policy_use_case.rs
            PolicyUseCase::re_evaluate_one_active: RepositoryFormat::Generic
            PolicyUseCase::re_evaluate_one_rejected: RepositoryFormat::Generic
        hort-app/src/use_cases/release_clearance.rs
            resolve_curation_clearance: RepositoryFormat::Generic
        "#,
    },
    Decision {
        id: "generic-dead-fallback",
        fact: "The fallback of a format parse that cannot fail.",
        owner: "`RepositoryFormat`'s `FromStr`.",
        disposition: NotAGate(
            "`FromStr` is infallible, because an unknown name parses to \
                               `Other`, so the `Generic` fallback is never taken.",
        ),
        sites: r#"
        hort-config/src/curation_rule.rs
            validate_curation_rule: RepositoryFormat::Generic
        hort-config/src/repository.rs
            validate_repository: RepositoryFormat::Generic
        "#,
    },
    Decision {
        id: "scanner-backends",
        fact: "Which scanner and provenance backends exist and which are on by default.",
        owner: "The scanner and verifier adapters registered at the composition root.",
        disposition: NotAGate("Decides by backend name, not by format."),
        sites: r#"
        hort-app/src/scanning.rs
            KNOWN_SCAN_BACKENDS: lit:{osv trivy}
        hort-config/src/scan_policy.rs
            default_provenance_backends: lit:cosign
            default_scan_backends: lit:trivy
        hort-domain/src/entities/scan_policy.rs
            ScanPolicyProjection::validate_provenance_config: const:COSIGN_KEY_BACKEND
        hort-domain/src/policy/scan.rs
            DefaultPolicy::block_on_critical_default_backends: lit:trivy
        "#,
    },
    Decision {
        id: "error-text",
        fact: "An error classified by its text, and a persisted outcome decoded by its tag.",
        owner: "The component that raised the error or wrote the outcome.",
        disposition: NotAGate("The text names an error condition, not a format."),
        sites: r#"
        hort-app/src/metrics.rs
            UpstreamErrorKind::from_domain_error: const:UPSTREAM_SENTINEL_PREFIX lit:{body_too_large
                ca_unknown checksum_mismatch network_error not_found parse_error pin_mismatch
                rate_limited success timeout unauthorized upstream_4xx upstream_5xx}
        hort-app/src/pull_dedup.rs
            classify_app_error: "lit:ca unknown" "lit:not found" "lit:pin mismatch"
                "lit:rate limited" "lit:timed out" "lit:too large" lit:{401 403 404 429 4xx 5xx
                body_too_large ca_unknown checksum connection dns network not_found parse
                pin_mismatch rate_limited timeout unauthorized upstream_4xx upstream_5xx}
            decode_outcome: lit:{bytes_b64 content_hash expires_at failed in_flight kind leader
                message succeeded_blob succeeded_metadata upstream_kind}
            upstream_kind_from_str: lit:{body_too_large ca_unknown checksum_mismatch network_error
                not_found parse_error pin_mismatch rate_limited success timeout unauthorized
                upstream_4xx upstream_5xx}
        hort-app/src/task_handlers/prefetch_ingest.rs
            is_upstream_not_found: "lit:not found" lit:{404 not_found}
        hort-app/src/use_cases/ingest_use_case.rs
            classify_ingest_error: lit:Repository
        hort-app/src/use_cases/scan_orchestration.rs
            is_report_too_large_error: const:SCAN_REPORT_TOO_LARGE_MARKER
        hort-app/src/use_cases/subscription_use_case.rs
            SubscriptionUseCase::create: lit:subscription
        "#,
    },
    Decision {
        id: "prose-tables",
        fact: "A documentation table: its literals are prose that tests and error messages read.",
        owner: "The module that holds the table.",
        disposition: NotAGate(
            "Prose, not keys: nothing compares a value against these strings, \
                               so they are matched by `lit:*`.",
        ),
        sites: r#"
        hort-app/src/lifecycle_dependency_registry.rs
            DEPENDENCY_EDGES: lit:*
        hort-app/src/use_cases/apply_config_use_case.rs
            ApplyConfigUseCase::run_pre_write_validation: const:PRE_WRITE_REJECT_ROWS
            PRE_WRITE_REJECT_ROWS: lit:*
        hort-domain/src/entities/quarantine_transitions.rs
            COMPLETE_PROVENANCE_TRIGGERS: lit:*
            QUARANTINE_TRANSITIONS: lit:* const:{COMPLETE_PROVENANCE_TRIGGERS
                RELEASE_FROM_REJECTED_TRIGGERS RELEASE_TRIGGERS}
            RELEASE_FROM_REJECTED_TRIGGERS: lit:* const:RELEASE_PAIRING_TRIGGER
            RELEASE_TRIGGERS: const:RELEASE_PAIRING_TRIGGER
        hort-domain/src/entities/rbac.rs
            SERVICE_ACCOUNT_FORBIDDEN_PERMISSIONS: lit:*
        "#,
    },
    Decision {
        id: "identity-and-authz",
        fact: "Identity and authorization vocabulary: the admin role, token kinds and prefixes, \
               reserved names, federated-identity claims.",
        owner: "The authorization model.",
        disposition: NotAGate("Names principals and claims, not formats."),
        sites: r#"
        hort-app/src/cli_session_signing.rs
            CliSessionTokenSigner::verify: const:CLI_SESSION_TOKEN_KIND
        hort-app/src/dispatcher/dispatcher.rs
            NotificationDispatcher::synthesise_principal: lit:admin
        hort-app/src/lint/permission_grants.rs
            RESERVED_CLAIM_NAMES: lit:{cli_session service_account}
        hort-app/src/rbac.rs
            RbacEvaluator::derive_cli_session_cap: lit:admin
            RbacEvaluator::effective_grants: lit:admin
            RbacEvaluator::user_grants_authorize: lit:admin
            add_admin_claim_if_admin: lit:admin
        hort-app/src/task_handlers/service_account_rotation.rs
            decide: const:MANAGED_BY
        hort-app/src/use_cases/api_token_use_case.rs
            ApiTokenUseCase::run_issuance_gates: const:BOOTSTRAP_ADMIN_USERNAME
            principal_is_admin: lit:admin
        hort-app/src/use_cases/authenticate_use_case.rs
            AuthenticateUseCase::authenticate_bearer_with_client_ip: const:ADMIN_ROLE
        hort-app/src/use_cases/pat_validation_use_case.rs
            parse_pat_token_format: lit:{hort_ pat svc}
        hort-config/src/lint_config.rs
            RESERVED_ALLOWLIST_NAMES: lit:{admin cli_session service_account}
        hort-config/src/pg_identity.rs
            parse_pg_application_name: lit:hort-
        hort-config/src/service_account.rs
            DISCRIMINATING_CLAIMS: lit:{aud environment ref workflow}
            REPO_SCOPE_ONLY_CLAIMS: lit:{project_path repository}
            SUBJECT_IDENTIFYING_CLAIMS: lit:{project_path repository sub}
            detect_under_constrained_federated_identities: const:{DISCRIMINATING_CLAIMS
                REPO_SCOPE_ONLY_CLAIMS}
            validate_service_account: const:SUBJECT_IDENTIFYING_CLAIMS
        hort-domain/src/entities/service_account.rs
            parse_backing_username: lit:sa:
        "#,
    },
    Decision {
        id: "url-scheme",
        fact: "Whether a URL's scheme is allowed, and the refusal of path traversal.",
        owner: "The component that validates the URL.",
        disposition: NotAGate(
            "Applies the same way to every format; the HTTPS rule for metadata \
                               URLs is single-sourced and has its own guard.",
        ),
        sites: r#"
        hort-app/src/use_cases/subscription_use_case.rs
            SubscriptionUseCase::create: lit:http
            SubscriptionUseCase::update: lit:http
        hort-config/src/oidc_issuer.rs
            validate_oidc_issuer: lit:{http:// https://}
        hort-config/src/repository.rs
            is_http_url_with_host: lit:{http:// https://}
        hort-config/src/upstream_mapping.rs
            validate_tls_material: lit:https://
            validate_upstream_mapping: lit:{http:// https://}
            validate_upstream_name_prefix: lit:..
        hort-domain/src/entities/subscription.rs
            validate_webhook_url: lit:{http https}
        hort-domain/src/ports/format_handler.rs
            require_https_metadata_url: lit:https://
        hort-domain/src/ports/repository_upstream_mapping_repository.rs
            RepositoryUpstreamMapping::new: lit:{http https}
            validate_upstream_name_prefix: lit:..
        "#,
    },
    Decision {
        id: "wire-codec",
        fact: "The persisted or configured spelling of a format-neutral enum.",
        owner: "The enum itself.",
        disposition: NotAGate(
            "A codec for values that are not formats; a new format adds no \
                               value here.",
        ),
        sites: r#"
        hort-config/src/envelope.rs
            ApiVersion::from_str: lit:{project-hort.de/v1 project-hort.de/v1beta1}
            Kind::KNOWN: lit:{ArtifactRepository ClaimMapping CurationRule Exclusion OidcIssuer
                PermissionGrant PermissionGrantLintConfig RetentionPolicy ScanPolicy ServiceAccount
                UpstreamMapping}
            Kind::from_str: lit:{ArtifactRepository ClaimMapping CurationRule Exclusion OidcIssuer
                PermissionGrant PermissionGrantLintConfig RetentionPolicy ScanPolicy ServiceAccount
                UpstreamMapping}
        hort-domain/src/entities/api_token.rs
            IssuedVia::parse_stored: lit:{admin_cli bootstrap federation_exchange http_mint
                service_account_rotation unknown}
        hort-domain/src/entities/artifact.rs
            QuarantineStatus::from_str: lit:{none quarantined rejected released scan_indeterminate}
        hort-domain/src/entities/curation_rule.rs
            CurationRuleAction::from_str: lit:{allow block warn}
        hort-domain/src/entities/managed_by.rs
            ManagedBy::from_str: lit:{gitops local}
        hort-domain/src/entities/oidc_issuer.rs
            JwtAlg::from_str: lit:{ES256 ES384 RS256 RS384 RS512}
        hort-domain/src/entities/rbac.rs
            Permission::from_str: lit:{admin admin_task_invoke curate delete destroy_content
                destroy_record prefetch read read_metrics write}
        hort-domain/src/entities/repository.rs
            CurationAction::from_str: lit:{allow review}
            IndexMode::from_str: lit:{include_pending released_only}
            ReplicationPriority::from_str: lit:{immediate local_only on_demand scheduled}
            RepositoryType::from_str: lit:{hosted proxy staging virtual}
        hort-domain/src/entities/scan_policy.rs
            NegligibleAction::from_str: lit:{block ignore warn}
            ProvenanceMode::from_str: lit:{off required verify_if_present}
            ScanEnforcement::from_str: lit:{record reject}
            SeverityThreshold::from_str: lit:{critical high low medium}
        hort-domain/src/entities/service_account.rs
            SecretFormat::from_str: lit:{dockerconfigjson opaque}
        hort-domain/src/entities/user.rs
            AuthProvider::from_str: lit:{ldap local oidc saml}
        hort-domain/src/events/domain_event.rs
            DomainEvent::serde_key_for_event_type: lit:{RetentionPolicyArchived
                RetentionPolicyCreated RetentionPolicyEvaluated RetentionPolicyUpdated}
        hort-domain/src/events/mod.rs
            Actor::from_persisted: lit:{retention_scheduler system timer}
            StreamId::from_str: lit:{admin artifact artifact_group auth authorization curation
                download_audit policy ref repository retention_policy token_use user}
        hort-domain/src/policy/license.rs
            parse_action: lit:{allow block warn}
        hort-domain/src/ports/composite_scan_observation.rs
            CompositeAssessment::parse: lit:{assessed deterministic_refusal nothing_to_compose
                transient_refusal}
            GateDecision::parse: lit:{clean findings_recorded reject}
        hort-domain/src/ports/held_set_reader.rs
            HeldBucket::from_str: lit:{constituent in_own_right}
        hort-domain/src/retention/mode.rs
            RetentionEvaluationMode::from_str: lit:{dry_run execute}
        "#,
    },
    Decision {
        id: "cas-digest",
        fact: "How a `sha256:` digest is spelled and stripped.",
        owner: "Content addressing, ADR 0003.",
        disposition: NotAGate(
            "Every stored byte is addressed by SHA-256 whatever its format, so \
                               the prefix decides nothing per format.",
        ),
        sites: r#"
        hort-app/src/task_handlers/oci_index_child_ingest.rs
            parse_child_digest: lit:sha256:
        hort-app/src/use_cases/curation_use_case.rs
            normalize_curation_digest: const:SHA256_DIGEST_ALGORITHM
        hort-app/src/use_cases/provenance_orchestration.rs
            parse_sha256_digest: lit:sha256:
        hort-domain/src/oci.rs
            parse_oci_artifact_path: lit:sha256:
            parse_sha256_digest: lit:sha256:
        hort-domain/src/provenance_bundle.rs
            extract_keyed_dsse_signature: lit:sha256
        "#,
    },
    Decision {
        id: "advisory-classes",
        fact: "Which advisory classes are informational.",
        owner: "The advisory database's vocabulary.",
        disposition: NotAGate(
            "Decided by a finding's class, not its format, and no format adds a \
                               class.",
        ),
        sites: r#"
        hort-domain/src/types/finding.rs
            is_informational_class: lit:{notice unmaintained unsound}
        "#,
    },
    Decision {
        id: "task-params",
        fact: "A task's own parameters, cursor and counters, and the kinds of its own jobs read \
               back.",
        owner: "The task handler.",
        disposition: NotAGate("Keys of the handler's own payload, not formats."),
        sites: r#"
        hort-app/src/task_handlers/oci_membership_edge_backfill.rs
            resolve_batch_size: lit:batch_size
            resolve_ignore_skip_markers: lit:ignore_skip_markers
        hort-app/src/task_handlers/prefetch_tick.rs
            PrefetchTickHandler::read_cursor: lit:cursor
        hort-app/src/task_handlers/provenance_verify.rs
            ProvenanceVerifyHandler::run: lit:unreadable_skipped
        hort-app/src/task_handlers/retention_evaluate.rs
            RetentionEvaluateHandler::read_cursor: lit:cursor
            RetentionEvaluateHandler::run: lit:mode
        hort-app/src/task_handlers/wheel_metadata_backfill.rs
            resolve_batch_size: lit:batch_size
            resolve_ignore_skip_markers: lit:ignore_skip_markers
        hort-app/src/use_cases/self_service_prefetch_use_case.rs
            SelfServicePrefetchUseCase::get_prefetch_job_outcome: lit:{prefetch
                prefetch-dependencies repository_id}
        hort-domain/src/events/authorization_events.rs
            retention_evaluate_mode: lit:mode
        "#,
    },
    Decision {
        id: "metric-labels",
        fact: "The result labels of the checkpoint metric.",
        owner: "The checkpoint handler.",
        disposition: NotAGate("Format-neutral labels."),
        sites: r#"
        hort-app/src/task_handlers/eventstore_checkpoint.rs
            CHECKPOINT_RESULTS: const:{RESULT_ANCHOR_WRITE_FAILED RESULT_EMITTED RESULT_SIGN_FAILED}
        "#,
    },
    Decision {
        id: "config-vocabulary",
        fact: "Operator configuration vocabulary: envelope kinds, enum values, policy keys, auth \
               modes, storage backends and rule names.",
        owner: "The configuration schema.",
        disposition: NotAGate(
            "Values an operator chooses that are not formats; a new format adds \
                               none.",
        ),
        sites: r#"
        hort-app/src/use_cases/apply_config_use_case.rs
            UpstreamHostAllowlist::parse: const:STRICT_SENTINEL
        hort-app/src/use_cases/apply_config_use_case/curation.rs
            ApplyConfigUseCase::run_retroactive_curation_for_rule: lit:{curation-block
                curation-warn}
        hort-app/src/use_cases/apply_config_use_case/service_accounts.rs
            build_service_account_from_spec: lit:{dockerconfigjson opaque}
        hort-app/src/use_cases/apply_config_use_case/upstream_mappings.rs
            build_upstream_mapping_from_spec: lit:{anonymous basic bearer_challenge}
        hort-app/src/use_cases/eventstore_retention_use_case.rs
            canonical_retention_rules: const:ARTIFACT_LIFECYCLE_TERMINAL
        hort-app/src/use_cases/ingest_use_case.rs
            IngestUseCase::ingest_direct: lit:{curation-block curation-warn}
            IngestUseCase::ingest_with_verification: lit:{cascade_internal curation-warn}
        hort-config/src/claim_mapping.rs
            parse_claim_mapping: lit:ClaimMapping
        hort-config/src/curation_rule.rs
            parse_curation_rule: lit:CurationRule
            validate_curation_rule: lit:{allow block warn}
        hort-config/src/desired.rs
            parse_one_file: lit:{ArtifactRepository ClaimMapping CurationRule Exclusion OidcIssuer
                PermissionGrant PermissionGrantLintConfig RetentionPolicy ScanPolicy ServiceAccount
                UpstreamMapping kind mappings}
        hort-config/src/exclusion.rs
            parse_exclusion: lit:Exclusion
        hort-config/src/lint_config.rs
            parse_lint_config: lit:PermissionGrantLintConfig
        hort-config/src/oidc_issuer.rs
            default_allowed_algorithms: lit:RS256
            parse_oidc_issuer: lit:OidcIssuer
            validate_oidc_issuer: lit:{ES256 ES384 RS256 RS384 RS512}
        hort-config/src/permission_grant.rs
            parse_permission_grant: lit:PermissionGrant
            validate_permission_grant: lit:{admin admin_task_invoke curate delete destroy_content
                destroy_record prefetch read read_metrics write}
        hort-config/src/repository.rs
            VALID_STORAGE_BACKENDS: lit:{filesystem s3}
            parse_repository: lit:{ArtifactRepository credentials proxy spec}
            validate_replication_priority_field: lit:{immediate local_only on_demand scheduled}
            validate_repo_type_field: lit:{hosted proxy staging virtual}
            validate_storage_backend: const:VALID_STORAGE_BACKENDS
        hort-config/src/retention_policy.rs
            parse_retention_policy: lit:RetentionPolicy
        hort-config/src/scan_policy.rs
            parse_scan_policy: lit:ScanPolicy
            validate_scan_policy: lit:{block critical high ignore low medium off record reject
                required verify_if_present warn}
        hort-config/src/scope.rs
            deserialize: lit:global
        hort-config/src/service_account.rs
            ALLOWED_SECRET_FORMATS: lit:{dockerconfigjson opaque}
            parse_service_account: lit:ServiceAccount
            validate_target_secret: const:ALLOWED_SECRET_FORMATS
        hort-config/src/upstream_mapping.rs
            AUTH_VARIANTS: const:{AUTH_ANONYMOUS AUTH_BASIC AUTH_BEARER_CHALLENGE}
            parse_upstream_mapping: lit:UpstreamMapping
            validate_allowed_realm_hosts: const:AUTH_BEARER_CHALLENGE
            validate_upstream_mapping: const:{AUTH_ANONYMOUS AUTH_BASIC AUTH_BEARER_CHALLENGE
                AUTH_VARIANTS}
        hort-domain/src/policy/age.rs
            evaluate_age_gates: const:RULE
        hort-domain/src/policy/license.rs
            evaluate_license_policy: lit:{action allow_unknown allowed_licenses denied_licenses
                name}
        "#,
    },
    Decision {
        id: "neutral-keyspaces",
        fact: "Ephemeral-store key prefixes for format-neutral state.",
        owner: "The component that writes the keys.",
        disposition: NotAGate("No format writes these keys."),
        sites: r#"
        hort-app/src/ephemeral_keyspace.rs
            KEYSPACE_REGISTRY: lit:{advisory:osv: auth:event: cli-session-cutoff:
                cli-session-revoked: idem-task: pat-attempt-counter: pat-attempt: pulldedup:
                stateful_upload: token_use:audit:throttle: upload_sessions:}
        "#,
    },
    Decision {
        id: "format-word-in-prose",
        fact: "A constant whose text names a format only as an example, or names the build tool.",
        owner: "The constant's own module.",
        disposition: NotAGate(
            "The word is prose, an example hostname or Cargo's own build \
                               variable; nothing decides by it.",
        ),
        sites: r#"
        hort-config/src/pg_identity.rs
            pg_application_name: lit:CARGO_PKG_VERSION
        hort-config/src/user_agent.rs
            DEFAULT_USER_AGENT: const:DEFAULT_USER_AGENT
        hort-domain/src/ports/repository_upstream_mapping_repository.rs
            FORM: const:FORM
        "#,
    },
];

// ---------------------------------------------------------------------------
// Reading the inventory
// ---------------------------------------------------------------------------

/// What one inventory token matches.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pattern {
    Exact(String),
    /// `lit:*`: every literal of the item.
    AnyLiteral,
}

impl Pattern {
    fn matches(&self, token: &str) -> bool {
        match self {
            Self::Exact(expected) => expected == token,
            Self::AnyLiteral => token.starts_with("lit:"),
        }
    }
}

/// One `(file, item, pattern)` of a decision.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    decision: &'static str,
    file: String,
    item: String,
    pattern: Pattern,
}

const FILE_INDENT: usize = 8;
const ITEM_INDENT: usize = 12;
const CONTINUATION_INDENT: usize = 16;

/// Split a token run at whitespace, keeping a quoted token and a
/// `prefix{…}` group whole.
fn split_tokens(run: &str) -> Vec<(bool, String)> {
    let chars: Vec<char> = run.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        if chars[i] == '"' {
            let close = (i + 1..chars.len())
                .find(|&j| chars[j] == '"')
                .unwrap_or_else(|| panic!("unterminated quoted token in `{run}`"));
            out.push((true, chars[i + 1..close].iter().collect()));
            i = close + 1;
            continue;
        }
        let mut j = i;
        let mut depth = 0usize;
        while j < chars.len() && (depth > 0 || !chars[j].is_whitespace()) {
            match chars[j] {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
            j += 1;
        }
        out.push((false, chars[i..j].iter().collect()));
        i = j;
    }
    out
}

/// Expand one token into its patterns.
fn expand(quoted: bool, token: &str) -> Vec<Pattern> {
    if quoted {
        return vec![Pattern::Exact(token.to_owned())];
    }
    if token == "lit:*" {
        return vec![Pattern::AnyLiteral];
    }
    match token.split_once('{') {
        Some((prefix, rest)) if token.ends_with('}') => rest[..rest.len() - 1]
            .split_whitespace()
            .map(|member| Pattern::Exact(format!("{prefix}{member}")))
            .collect(),
        _ => vec![Pattern::Exact(token.to_owned())],
    }
}

/// Every entry of one decision.
fn entries(decision: &Decision) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut file: Option<String> = None;
    let mut pending: Option<(String, String)> = None;
    let mut flush = |pending: &mut Option<(String, String)>, file: &Option<String>| {
        if let Some((item, run)) = pending.take() {
            let file = file.clone().expect("an item line follows a file line");
            for (quoted, token) in split_tokens(&run) {
                for pattern in expand(quoted, &token) {
                    out.push(Entry {
                        decision: decision.id,
                        file: format!("crates/{file}"),
                        item: item.clone(),
                        pattern,
                    });
                }
            }
        }
    };
    for line in decision.sites.lines() {
        let text = line.trim_start();
        if text.is_empty() {
            continue;
        }
        match line.len() - text.len() {
            FILE_INDENT => {
                flush(&mut pending, &file);
                file = Some(text.to_owned());
            }
            ITEM_INDENT => {
                flush(&mut pending, &file);
                // An item name holds `::`, so the separator is the `:`
                // followed by a space, or the one that ends the line.
                let head_end = text
                    .find(": ")
                    .or_else(|| text.strip_suffix(':').map(str::len))
                    .unwrap_or_else(|| panic!("{}: `{text}` is not `item: tokens`", decision.id));
                pending = Some((text[..head_end].to_owned(), text[head_end + 1..].to_owned()));
            }
            CONTINUATION_INDENT => {
                let (_, run) = pending
                    .as_mut()
                    .unwrap_or_else(|| panic!("{}: a continuation with no item", decision.id));
                run.push(' ');
                run.push_str(text);
            }
            other => panic!(
                "{}: `{text}` is indented {other}, not 8, 12 or 16",
                decision.id
            ),
        }
    }
    flush(&mut pending, &file);
    out
}

// ---------------------------------------------------------------------------
// The scan, and holding it against the inventory
// ---------------------------------------------------------------------------

/// The derived context: vocabulary, string constants, correlated variants
/// and format-named contract members.
fn context(files: &[SourceFile]) -> Context {
    let enums = enum_census(files);
    let vocabulary = vocabulary(&enums, HOMONYMS);
    let string_consts = files
        .iter()
        .flat_map(|f| {
            f.index
                .consts
                .iter()
                .filter(|c| c.name != "_" && holds_string(f, c))
                .map(|c| c.name.clone())
        })
        .collect();
    let mut correlated: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in CORRELATED {
        let declared = enums.get(c.enumeration).unwrap_or_else(|| {
            panic!(
                "`{}` is declared correlated but is no longer an enum in scope",
                c.enumeration
            )
        });
        let all: BTreeSet<String> = declared.iter().flat_map(|(_, v)| v.clone()).collect();
        let chosen: BTreeSet<String> = if c.variants == ["*"] {
            all
        } else {
            for v in c.variants {
                assert!(
                    all.contains(*v),
                    "`{}::{v}` is no longer a variant",
                    c.enumeration
                );
            }
            c.variants.iter().map(|v| (*v).to_owned()).collect()
        };
        correlated.insert(c.enumeration.to_owned(), chosen);
    }
    let port = files
        .iter()
        .find(|f| f.rel == FORMAT_PORT_FILE)
        .expect("the format port file is in scope");
    let format_named_members = contract_members(port)
        .into_iter()
        .map(|(_, member, _)| member)
        .filter(|member| names_a_format(member, &vocabulary))
        .collect();
    Context {
        string_consts,
        vocabulary,
        correlated,
        format_named_members,
    }
}

fn scan(files: &[SourceFile]) -> Vec<Site> {
    let ctx = context(files);
    files.iter().flat_map(|f| scan_file(f, &ctx)).collect()
}

struct Census {
    files: Vec<SourceFile>,
    ctx: Context,
    sites: Vec<Site>,
}

/// The scan of the real tree, shared by every test in this binary.
fn census() -> &'static Census {
    static CENSUS: OnceLock<Census> = OnceLock::new();
    CENSUS.get_or_init(|| {
        let files = production_sources(&rust_scan::workspace_root());
        let ctx = context(&files);
        let sites = files.iter().flat_map(|f| scan_file(f, &ctx)).collect();
        Census { files, ctx, sites }
    })
}

/// The inventory held against a scan.
#[derive(Default)]
struct Verdict {
    unclassified: Vec<String>,
    stale: Vec<String>,
    double: Vec<String>,
}

fn hold(sites: &[Site], inventory: &[Decision]) -> Verdict {
    let all: Vec<Entry> = inventory.iter().flat_map(entries).collect();
    let mut by_item: BTreeMap<(&str, &str), Vec<&Entry>> = BTreeMap::new();
    for entry in &all {
        by_item
            .entry((&entry.file, &entry.item))
            .or_default()
            .push(entry);
    }
    let mut used: BTreeSet<&Entry> = BTreeSet::new();
    let mut verdict = Verdict::default();
    for site in sites {
        let claims: Vec<&Entry> = by_item
            .get(&(site.key.file.as_str(), site.key.item.as_str()))
            .map(|candidates| {
                candidates
                    .iter()
                    .copied()
                    .filter(|e| e.pattern.matches(&site.key.token))
                    .collect()
            })
            .unwrap_or_default();
        let shown = format!(
            "{}:{}  {}  {}  ({:?}, {})",
            site.key.file, site.line, site.key.item, site.key.token, site.axis, site.position
        );
        match claims.as_slice() {
            [] => verdict.unclassified.push(shown),
            [one] => {
                used.insert(one);
            }
            many => {
                let ids: Vec<&str> = many.iter().map(|e| e.decision).collect();
                verdict.double.push(format!("{shown} — claimed by {ids:?}"));
                used.extend(many.iter().copied());
            }
        }
    }
    for entry in &all {
        if !used.contains(entry) {
            verdict.stale.push(format!(
                "{}: {} {} {:?} matches no site",
                entry.decision, entry.file, entry.item, entry.pattern
            ));
        }
    }
    verdict
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

/// The census itself: every site is claimed by exactly one decision, and
/// every entry claims a site.
#[test]
fn every_site_is_classified_and_every_entry_is_live() {
    let verdict = hold(&census().sites, INVENTORY);
    assert!(
        verdict.unclassified.is_empty(),
        "{} site(s) where a decision may differ by format are not in the inventory. Each is \
         a place a format can be decided below the format. Read it, then add it to the \
         decision whose fact it spells — or a new decision with its fact, its owner (the \
         component whose change alters the fact) and its disposition:\n  {}",
        verdict.unclassified.len(),
        verdict.unclassified.join("\n  ")
    );
    assert!(
        verdict.double.is_empty(),
        "site(s) claimed by more than one entry — one site spells one fact:\n  {}",
        verdict.double.join("\n  ")
    );
    assert!(
        verdict.stale.is_empty(),
        "inventory entries that match no site any more. The code moved or the decision went \
         away; update or delete the entry, so the inventory describes the code that exists:\n  \
         {}",
        verdict.stale.join("\n  ")
    );
}

/// The inventory's own shape: unique ids, stated facts, owners and reasons,
/// and the wildcard kept to prose.
#[test]
fn every_decision_states_its_fact_owner_and_reason() {
    let mut ids = BTreeSet::new();
    for decision in INVENTORY {
        assert!(
            ids.insert(decision.id),
            "decision id `{}` is used twice",
            decision.id
        );
        for (what, text) in [
            ("fact", decision.fact),
            ("owner", decision.owner),
            ("reason", decision.disposition.reason()),
        ] {
            assert!(
                !text.trim().is_empty(),
                "decision `{}` states no {what}",
                decision.id
            );
        }
        let parsed = entries(decision);
        assert!(
            !parsed.is_empty(),
            "decision `{}` names no site",
            decision.id
        );
        if decision.id != PROSE_TABLES {
            assert!(
                parsed.iter().all(|e| e.pattern != Pattern::AnyLiteral),
                "decision `{}` uses `lit:*`. The wildcard is for prose tables only: anywhere \
                 else it would classify a literal that has not been read yet",
                decision.id
            );
        }
    }
    for (word, why) in HOMONYMS {
        assert!(!why.trim().is_empty(), "homonym `{word}` states no reason");
    }
    for c in CORRELATED {
        assert!(
            !c.why.trim().is_empty(),
            "correlated `{}` states no reason",
            c.enumeration
        );
    }
}

/// Counter-assertions: the corpus is real on every axis, and a known site
/// of every kind of gate — a format list, a compared constant, a key
/// prefix, an edge kind, a task kind, a field-effectivity tuple, a media
/// type, a variant arm, a format-named contract member and its call — is
/// still found where it is. A lexer change that silently drops one of these
/// makes the census vacuous where it matters most, while the inventory
/// check alone would only report the entry stale.
#[test]
fn every_axis_is_populated_and_the_known_sites_are_found() {
    let census = census();
    for axis in [Axis::StringKeyed, Axis::Variant, Axis::Structural] {
        let count = census.sites.iter().filter(|s| s.axis == axis).count();
        assert!(count > 0, "axis {axis:?} found no site at all");
    }
    let known: &[(Axis, &str, &str, &str)] = &[
        (
            Axis::StringKeyed,
            "hort-app/src/scanning.rs",
            "TRIVY_FORMATS",
            "lit:oci",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/scanning.rs",
            "OSV_FORMATS",
            "lit:pypi",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/provenance.rs",
            "TIER1_PROVENANCE_CAPABLE_FORMATS",
            "lit:oci",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/task_handlers/staging_sweep.rs",
            "FORMAT_OCI",
            "const:FORMAT_OCI",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/use_cases/ingest_use_case.rs",
            "IngestUseCase::extract_wheel_metadata_edge",
            "lit:.whl",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/ephemeral_keyspace.rs",
            "KEYSPACE_REGISTRY",
            "lit:cargo_index_proj:",
        ),
        (
            Axis::StringKeyed,
            "hort-domain/src/ports/list_deliverability.rs",
            "CLOSURE_EDGE_KINDS",
            "lit:oci_layer",
        ),
        (
            Axis::StringKeyed,
            "hort-domain/src/events/authorization_events.rs",
            "EVENT_TASK_KINDS",
            "lit:oci-index-child-ingest",
        ),
        (
            Axis::StringKeyed,
            "hort-config/src/repository.rs",
            "validate_index_upstream_url",
            "lit:cargo",
        ),
        (
            Axis::StringKeyed,
            "hort-config/src/desired.rs",
            "NAME_PREFIX",
            "const:NAME_PREFIX",
        ),
        (
            Axis::StringKeyed,
            "hort-domain/src/oci.rs",
            "layer_media_type_is_openable",
            "const:OCI_LAYER_TAR_MEDIA_TYPE",
        ),
        (
            Axis::Variant,
            "hort-app/src/use_cases/upstream_index_cache_invalidator.rs",
            "derive_cache_keys",
            "RepositoryFormat::Npm",
        ),
        (
            Axis::Variant,
            "hort-app/src/use_cases/scan_kind_resolution.rs",
            "scan_kind_of",
            "ArtifactKind::Other",
        ),
        (
            Axis::Variant,
            "hort-config/src/repository.rs",
            "VIRTUAL_SERVE_SUPPORTED_FORMATS",
            "RepositoryFormat::Maven",
        ),
        (
            Axis::Variant,
            "hort-app/src/use_cases/self_service_prefetch_use_case.rs",
            "SelfServicePrefetchUseCase::enqueue_self_service",
            "RepositoryFormat::Oci",
        ),
        (
            Axis::Variant,
            "hort-app/src/use_cases/ingest_use_case.rs",
            "IngestUseCase::ingest_verified",
            "HashAlgorithm::Sha512",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/use_cases/ingest_use_case.rs",
            "IngestUseCase::extract_wheel_metadata_edge",
            "lit:wheel_metadata",
        ),
        (
            Axis::StringKeyed,
            "hort-app/src/task_handlers/wheel_metadata_backfill.rs",
            "WheelMetadataBackfillHandler::kind",
            "lit:wheel-metadata-backfill",
        ),
        (
            Axis::Structural,
            "hort-domain/src/ports/format_handler.rs",
            "FormatHandler",
            "member:extract_wheel_metadata_bytes",
        ),
        (
            Axis::Structural,
            "hort-app/src/task_handlers/oci_membership_edge_backfill.rs",
            "OciMembershipEdgeBackfillHandler::repair",
            "call:extract_oci_manifest_blob_refs",
        ),
        (
            Axis::Structural,
            "hort-app/src/use_cases/index_serve.rs",
            "PypiVersionPayload",
            "type",
        ),
    ];
    for (axis, file, item, token) in known {
        let key = SiteKey {
            file: format!("crates/{file}"),
            item: (*item).to_owned(),
            token: (*token).to_owned(),
        };
        assert!(
            census.sites.iter().any(|s| s.key == key && s.axis == *axis),
            "the census no longer finds {file} {item} {token} on axis {axis:?}; the lexer or \
             the scope stopped reaching a site the census exists to see"
        );
    }
}

/// Every enum the vocabulary marks — a variant naming a format word, or an
/// enum named for one or declared in a format-named module — is declared in
/// [`CORRELATED`] with at least the variants it marks. Without this, a new
/// enum in `oci.rs` would be invisible to axis 2 until someone remembered it.
#[test]
fn every_vocabulary_candidate_is_declared() {
    let census = census();
    let candidates = candidate_variants(&census.files, &census.ctx.vocabulary);
    let mut missing = Vec::new();
    for (enumeration, variants) in &candidates {
        let declared = census.ctx.correlated.get(enumeration);
        for variant in variants {
            if !declared.is_some_and(|d| d.contains(variant)) {
                missing.push(format!("{enumeration}::{variant}"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "variants the vocabulary marks as naming a format, not declared in CORRELATED: {missing:?}. \
         Declare the enum with its reason, or — if the word that marked it is not a format word \
         here — add the word to HOMONYMS with its reason"
    );
    let raw_vocabulary = vocabulary(&enum_census(&census.files), &[]);
    for (word, _) in HOMONYMS {
        assert!(
            raw_vocabulary.contains(*word),
            "homonym `{word}` is no longer a word of {VOCABULARY_ANCHORS:?}; drop it"
        );
    }
}

/// Axis 2 matches variants by enum name. Two enums of one name would be
/// read as one, so a correlated name must be declared exactly once.
#[test]
fn every_correlated_enum_is_declared_once() {
    let enums = enum_census(&census().files);
    for c in CORRELATED {
        let declared = enums.get(c.enumeration).map_or(0, Vec::len);
        assert_eq!(
            declared, 1,
            "`{}` is declared {declared} times in scope; the variant scan matches by name and \
             cannot tell them apart",
            c.enumeration
        );
    }
}

/// A correlated variant imported bare (`use Enum::*`, `use Enum::{…}`) or
/// reached through a type alias is a use the scan cannot see.
#[test]
fn no_correlated_variant_is_spelled_where_the_scan_cannot_follow_it() {
    let census = census();
    let found: Vec<String> = census
        .files
        .iter()
        .flat_map(|f| unfollowable_variant_spellings(f, &census.ctx))
        .collect();
    assert!(
        found.is_empty(),
        "correlated variants reachable under a spelling axis 2 cannot follow — spell them \
         `Enum::Variant`:\n  {}",
        found.join("\n  ")
    );
}

/// The walk reads every production file: what it reaches is a subset of
/// what the crate compiles, the crate compiles every file on disk, and no
/// production module is declared through a `#[path]` the walk would not
/// follow.
#[test]
fn the_walk_reads_every_production_file() {
    let root = rust_scan::workspace_root();
    let census = census();
    assert_no_production_path_attribute(&census.files);
    for crate_dir in SCOPE_CRATES {
        let reached: BTreeSet<String> = census
            .files
            .iter()
            .filter(|f| f.rel.starts_with(&format!("{crate_dir}/")))
            .map(|f| f.rel.clone())
            .collect();
        let compiled = all_compiled_files(&root, crate_dir);
        let on_disk = files_on_disk(&root, crate_dir);
        assert!(
            reached.len() > 10,
            "{crate_dir}: the walk reached only {reached:?}"
        );
        assert!(
            reached.is_subset(&compiled),
            "{crate_dir}: the production walk reached files the crate does not compile"
        );
        let orphans: Vec<&String> = on_disk.difference(&compiled).collect();
        assert!(
            orphans.is_empty(),
            "{crate_dir}: files on disk no module declares, which the census cannot read: \
             {orphans:?}"
        );
    }
}

#[test]
fn the_known_out_of_scope_gates_are_still_where_they_were() {
    let root = rust_scan::workspace_root();
    for (file, needle, fact) in KNOWN_OUT_OF_SCOPE {
        let text = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|e| panic!("{file} must be readable: {e}"));
        assert!(
            text.contains(needle),
            "{file} no longer contains `{needle}`. What it spelled — {fact} — moved or went \
             away; update KNOWN_OUT_OF_SCOPE so it describes the code that exists"
        );
    }
}

/// The mutation check. Real on-disk source is edited in memory and the
/// census re-run over it: an added literal comparison, an added named
/// string set read as a set, an added correlated variant and an inline
/// format-named key each turn up as unclassified, and a deleted site turns
/// its entry stale. Proves the
/// green run above is a census that can fail, not a list that agrees with
/// itself.
#[test]
fn an_added_decision_turns_the_census_red() {
    let census = census();
    let baseline = hold(&census.sites, INVENTORY);
    assert!(baseline.unclassified.is_empty() && baseline.stale.is_empty());

    let target = "crates/hort-app/src/scanning.rs";
    let original = census
        .files
        .iter()
        .find(|f| f.rel == target)
        .expect("the mutation target is in scope")
        .raw
        .clone();
    let rerun = |raw: String| {
        let files: Vec<SourceFile> = census
            .files
            .iter()
            .map(|f| {
                if f.rel == target {
                    lex(target, raw.clone())
                } else {
                    f.clone()
                }
            })
            .collect();
        hold(&scan(&files), INVENTORY)
    };

    let anchor = "pub fn scan_backend_applies_to(backend: &str, format: &str) -> bool {";
    assert!(
        original.contains(anchor),
        "the mutation anchor moved in {target}"
    );
    let added = original.replacen(
        anchor,
        &format!(
            "{anchor}\n    if format == \"conda\" {{ return false; }}\n    \
             let _ = RepositoryFormat::Conda;\n    \
             if CONDA_SUBDIRS.contains(&format) {{ return false; }}\n    \
             let _edge = \"conda_channel\";"
        ),
        1,
    ) + "\nconst CONDA_SUBDIRS: &[&str] = &[\"noarch\"];\n";
    let verdict = rerun(added);
    for expected in [
        "scan_backend_applies_to  lit:conda  (StringKeyed, compare)",
        "scan_backend_applies_to  RepositoryFormat::Conda  (Variant, use)",
        "scan_backend_applies_to  const:CONDA_SUBDIRS  (StringKeyed, member-of)",
        "CONDA_SUBDIRS  lit:noarch  (StringKeyed, member)",
        "scan_backend_applies_to  lit:conda_channel  (StringKeyed, format-key)",
    ] {
        assert!(
            verdict.unclassified.iter().any(|u| u.ends_with(expected)),
            "the mutation `{expected}` did not turn the census red: {:?}",
            verdict.unclassified
        );
    }

    let trivy = "const TRIVY_FORMATS: &[&str] = &[\"oci\", ";
    assert!(
        original.contains(trivy),
        "the deletion anchor moved in {target}"
    );
    let deleted = original.replacen(trivy, "const TRIVY_FORMATS: &[&str] = &[", 1);
    let verdict = rerun(deleted);
    assert!(
        verdict
            .stale
            .iter()
            .any(|s| s.contains("TRIVY_FORMATS") && s.contains("lit:oci")),
        "deleting a classified site did not turn its entry stale: {:?}",
        verdict.stale
    );
}
