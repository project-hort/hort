//! **The** inbound `Authorization` rules: how a scheme token is matched,
//! and what the header turns out to carry.
//!
//! [`strip_auth_scheme`] answers the first and [`classify_authorization`]
//! the second; the classifier is the only caller of the scheme rule, so
//! every inbound surface gets both by making one call.
//!
//! # The scheme token
//!
//! RFC 7235 §2.1 defines `credentials = auth-scheme [ 1*SP ( token68 /
//! #auth-param ) ]`, and `auth-scheme` is a **token**, which §2.1 matches
//! **case-insensitively**. Two consequences a hand-written
//! `strip_prefix("Bearer ")` gets wrong, and a conformant client is
//! entitled to exercise either:
//!
//! - `authorization: bearer <token>` carries a Bearer credential. So do
//!   `BEARER`, `Bearer` and any other spelling.
//! - `Authorization: Bearer  <token>` — `1*SP`, one **or more** spaces —
//!   separates the scheme from the credential just as a single space does.
//!
//! Getting either wrong can turn a presented credential into an anonymous
//! request. The shared classifier below keeps malformed material distinct
//! from a genuinely absent credential.
//!
//! # Why these rules are shared rather than a convention
//!
//! The scheme rule has consumers in shared middleware and both OCI auth
//! surfaces, and re-typing it per consumer is how it came to be spelled
//! case-sensitively at all six, while the outbound `WWW-Authenticate`
//! parser (`hort_adapters_upstream_http::challenge`) spelled it
//! correctly. The case-insensitivity and the `1*SP` run are answered
//! **together**, in one call.
//!
//! The same argument reaches one level up, which is why
//! [`classify_authorization`] is here too rather than per surface: each
//! consumer held its own base64 / colon / empty-password decisions, and
//! two of them answered "no credential" for a broken one — on surfaces
//! where "no credential" means *admitted*. A consumer now receives the
//! verdict instead of deriving it, and the structural guard
//! `authorization_scheme_is_single_sourced` holds both rules here by
//! rejecting any other production read of the inbound header.
//!
//! It lives in `hort-http-core` because every consumer is an inbound-HTTP
//! crate and this is their common ancestor (ADR 0008). The outbound
//! challenge parser deliberately does **not** call it: it asks a
//! different question — "is the scheme of an already-split challenge
//! Bearer" — and an `hort-adapters-*` crate depending on an
//! `hort-http-*` crate would invert the layering.
//!
//! Wire-shape inventory and per-mechanism restrictions:
//! `docs/auth-catalog.md` entries 2 / 4 (Bearer) and 8 (Basic).

/// An `auth-scheme` hort accepts on an inbound `Authorization` header.
///
/// A closed set rather than a `&str` parameter: a caller free to pass any
/// string could spell the scheme differently at each site, and that
/// divergence is the entire failure [`strip_auth_scheme`] exists to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// RFC 7617 HTTP Basic. On every hort surface the password half is a
    /// token carrier and the username half is ignored — auth-catalog
    /// entry 8.
    Basic,
    /// RFC 6750 Bearer — auth-catalog entries 2 and 4.
    Bearer,
}

impl AuthScheme {
    /// The scheme token in its registered spelling. Only ever compared
    /// case-insensitively, so this is the canonical form for rendering a
    /// challenge, never a form an inbound header must match byte-wise.
    fn token(self) -> &'static str {
        match self {
            Self::Basic => "Basic",
            Self::Bearer => "Bearer",
        }
    }
}

/// Does `header_value` carry `scheme`, and if so what is the credential
/// after it?
///
/// `Some(credential)` when the leading `auth-scheme` token matches
/// `scheme` under ASCII case folding **and** at least one space follows
/// it. The whole `1*SP` run is the separator and is never part of the
/// returned credential.
///
/// `None` when the header carries a different scheme, or the scheme token
/// with no space after it (`"Bearer"` alone is RFC 7235 `credentials`
/// with no parameters — it carries nothing to validate).
///
/// The credential is returned verbatim otherwise: trailing whitespace,
/// emptiness and payload syntax are [`classify_authorization`]'s to
/// inspect. In particular `Some("")` is the answer for a scheme followed
/// by nothing but spaces, which the classifier folds into `Absent`.
pub fn strip_auth_scheme(header_value: &str, scheme: AuthScheme) -> Option<&str> {
    let token = scheme.token();
    let (candidate, rest) = header_value.split_at_checked(token.len())?;
    if !candidate.eq_ignore_ascii_case(token) {
        return None;
    }
    // `1*SP`: one space is mandatory, further spaces belong to the
    // separator rather than to the credential.
    Some(rest.strip_prefix(' ')?.trim_start_matches(' '))
}

/// What an inbound `Authorization` header carries, as
/// [`classify_authorization`] decides it.
///
/// Three buckets: an accepted carrier ([`Self::Bearer`], [`Self::Ok`]),
/// **no credential material** ([`Self::Absent`]), and material that was
/// presented and cannot be used (every remaining variant). Keeping the
/// last two apart is the whole point of the type — see
/// [`classify_authorization`] for why one answer cannot serve both.
///
/// The Basic password is a token carrier, so `Debug` prints neither it
/// nor a Bearer token.
#[derive(Clone, PartialEq, Eq)]
pub enum BasicCredentialsResult {
    /// `Bearer <credential>`, credential non-empty.
    Bearer(String),
    /// `Basic <b64(username:password)>`, password non-empty. The
    /// username is carrier metadata on every hort surface, never an
    /// identity claim — auth-catalog entry 8.
    Ok { username: String, password: String },
    /// No credential material: no header at all, or a scheme with an
    /// empty/whitespace-only credential, or a Basic payload whose
    /// decoded password is empty.
    Absent,
    /// `Basic` whose credential is not valid base64.
    MalformedBase64,
    /// `Basic` whose decoded bytes are not UTF-8, or carry no `:`. One
    /// variant for both: neither yields a password, and the operator
    /// signal is the same — a client sent a Basic payload that is not
    /// `username:password`.
    MissingColon,
    /// The header value is not visible ASCII, so there is no scheme to
    /// read (`HeaderValue::to_str` fails).
    InvalidHeader,
    /// A scheme that is neither `Bearer` nor `Basic` (`Digest`,
    /// `Negotiate`, …), or one of those two with something other than
    /// `1*SP` after the token.
    UnknownScheme,
}

impl BasicCredentialsResult {
    /// The warn-log label for this classification — total over the
    /// enum, deliberately not an `Option` keyed on "is this a refusal".
    ///
    /// Every log site reaches this from a catch-all arm, because the
    /// accepted variants carry payloads each site destructures first. An
    /// `Option` would therefore need a fallback label chosen at each
    /// site, and a variant added later would be logged under whichever
    /// string that site's catch-all happened to name. Here a new variant
    /// is a compile error at the one place its label belongs.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Bearer(_) => "bearer_credential",
            Self::Ok { .. } => "basic_credential",
            Self::Absent => "absent",
            Self::MalformedBase64 => "malformed_base64",
            Self::MissingColon => "missing_colon",
            Self::InvalidHeader => "invalid_header",
            Self::UnknownScheme => "unknown_scheme",
        }
    }
}

impl std::fmt::Debug for BasicCredentialsResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer(_) => write!(f, "Bearer(<redacted>)"),
            Self::Ok { username, .. } => f
                .debug_struct("Ok")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::Absent => write!(f, "Absent"),
            Self::MalformedBase64 => write!(f, "MalformedBase64"),
            Self::MissingColon => write!(f, "MissingColon"),
            Self::InvalidHeader => write!(f, "InvalidHeader"),
            Self::UnknownScheme => write!(f, "UnknownScheme"),
        }
    }
}

/// **The** inbound credential classification, for every surface that
/// reads `Authorization`.
///
/// Two answers, and which one a mode gets is decided here rather than by
/// each consumer:
///
/// - **No credential material** → [`BasicCredentialsResult::Absent`]: no
///   header, a scheme with an empty or whitespace-only credential, or a
///   Basic payload whose decoded password is empty. A caller that admits
///   anonymous callers may admit these.
/// - **Material presented and unusable** → one of the refusal variants,
///   each naming its reason. Every consumer refuses these, including the
///   ones that admit anonymous callers.
///
/// That asymmetry is the reason this lives in one function. Collapsing
/// "malformed" into "absent" is only safe where absent means refusal;
/// where absent means *admission* — an anonymous `/v2/*` read (ADR 0021),
/// the `/v2/auth` anonymous mint — the collapse does not degrade the
/// decision, it inverts it, and a broken credential is served as a
/// successful one. A consumer cannot be relied on to re-derive that: the
/// two OCI surfaces each had their own extractor returning `None` for
/// every mode, and `None` there meant yes.
///
/// `Bearer` is preferred over `Basic` when a value could satisfy both,
/// matching the hosted-format precedence; no header carries two schemes.
pub fn classify_authorization(headers: &axum::http::HeaderMap) -> BasicCredentialsResult {
    use base64::Engine as _;
    let Some(value) = headers.get(axum::http::header::AUTHORIZATION) else {
        return BasicCredentialsResult::Absent;
    };
    let Ok(raw) = value.to_str() else {
        return BasicCredentialsResult::InvalidHeader;
    };
    if let Some(token) = strip_auth_scheme(raw, AuthScheme::Bearer) {
        return if token.trim().is_empty() {
            BasicCredentialsResult::Absent
        } else {
            BasicCredentialsResult::Bearer(token.to_string())
        };
    }
    if let Some(encoded) = strip_auth_scheme(raw, AuthScheme::Basic) {
        let encoded = encoded.trim();
        if encoded.is_empty() {
            return BasicCredentialsResult::Absent;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            return BasicCredentialsResult::MalformedBase64;
        };
        let Ok(decoded) = String::from_utf8(decoded) else {
            return BasicCredentialsResult::MissingColon;
        };
        let Some((username, password)) = decoded.split_once(':') else {
            return BasicCredentialsResult::MissingColon;
        };
        return if password.trim().is_empty() {
            BasicCredentialsResult::Absent
        } else {
            BasicCredentialsResult::Ok {
                username: username.to_string(),
                password: password.to_string(),
            }
        };
    }
    if raw.eq_ignore_ascii_case("Basic") || raw.eq_ignore_ascii_case("Bearer") {
        BasicCredentialsResult::Absent
    } else {
        BasicCredentialsResult::UnknownScheme
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, HeaderMap, HeaderValue};
    use base64::Engine as _;

    fn classified(value: Option<HeaderValue>) -> BasicCredentialsResult {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(header::AUTHORIZATION, value);
        }
        classify_authorization(&headers)
    }

    #[test]
    fn no_credential_material_is_absent() {
        assert_eq!(classified(None), BasicCredentialsResult::Absent);
        for value in ["Bearer ", "Bearer   ", "Basic "] {
            assert_eq!(
                classified(Some(HeaderValue::from_str(value).unwrap())),
                BasicCredentialsResult::Absent
            );
        }
        let empty_password = base64::engine::general_purpose::STANDARD.encode("user:");
        assert_eq!(
            classified(Some(
                HeaderValue::from_str(&format!("Basic {empty_password}")).unwrap()
            )),
            BasicCredentialsResult::Absent
        );
    }

    #[test]
    fn unusable_present_credentials_keep_their_reason() {
        let no_colon = base64::engine::general_purpose::STANDARD.encode("useronly");
        let non_utf8 = base64::engine::general_purpose::STANDARD.encode([0xff]);
        for (value, expected, reason) in [
            (
                "Basic !!!".to_string(),
                BasicCredentialsResult::MalformedBase64,
                "malformed_base64",
            ),
            (
                format!("Basic {no_colon}"),
                BasicCredentialsResult::MissingColon,
                "missing_colon",
            ),
            (
                format!("Basic {non_utf8}"),
                BasicCredentialsResult::MissingColon,
                "missing_colon",
            ),
            (
                "Digest secret".to_string(),
                BasicCredentialsResult::UnknownScheme,
                "unknown_scheme",
            ),
        ] {
            let result = classified(Some(HeaderValue::from_str(&value).unwrap()));
            assert_eq!(result, expected);
            assert_eq!(result.reason(), reason);
        }
        let result = classified(Some(HeaderValue::from_bytes(b"Basic \xff").unwrap()));
        assert_eq!(result, BasicCredentialsResult::InvalidHeader);
        assert_eq!(result.reason(), "invalid_header");
    }

    #[test]
    fn debug_names_every_variant_and_redacts_the_carriers() {
        // A `{:?}` consumer — a log line, an `assert_eq!` failure — has
        // to be able to see which classification it holds without the
        // carried token appearing in the output.
        for (value, expected) in [
            (
                BasicCredentialsResult::Bearer("s3cret".into()),
                "Bearer(<redacted>)",
            ),
            (BasicCredentialsResult::Absent, "Absent"),
            (BasicCredentialsResult::MalformedBase64, "MalformedBase64"),
            (BasicCredentialsResult::MissingColon, "MissingColon"),
            (BasicCredentialsResult::InvalidHeader, "InvalidHeader"),
            (BasicCredentialsResult::UnknownScheme, "UnknownScheme"),
        ] {
            let rendered = format!("{value:?}");
            assert_eq!(rendered, expected);
            assert!(!rendered.contains("s3cret"));
        }
        let rendered = format!(
            "{:?}",
            BasicCredentialsResult::Ok {
                username: "__token__".into(),
                password: "s3cret".into(),
            }
        );
        assert!(rendered.contains("__token__"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("s3cret"), "{rendered}");
    }

    #[test]
    fn every_classification_names_itself_in_a_log() {
        // Total over the enum, which is the point: a log site reaches
        // this from a catch-all arm, so a variant with no label of its
        // own would be reported under a neighbour's.
        let encoded = base64::engine::general_purpose::STANDARD.encode("user:secret");
        for (value, expected) in [
            (None, "absent"),
            (Some("Bearer   ".to_string()), "absent"),
            (Some("Bearer tok".to_string()), "bearer_credential"),
            (Some(format!("Basic {encoded}")), "basic_credential"),
            (Some("Basic !!!".to_string()), "malformed_base64"),
            (Some("Digest secret".to_string()), "unknown_scheme"),
        ] {
            let header = value
                .as_deref()
                .map(|value| HeaderValue::from_str(value).unwrap());
            assert_eq!(classified(header).reason(), expected, "{value:?}");
        }
        let colonless = base64::engine::general_purpose::STANDARD.encode("useronly");
        assert_eq!(
            classified(Some(
                HeaderValue::from_str(&format!("Basic {colonless}")).unwrap()
            ))
            .reason(),
            "missing_colon"
        );
        assert_eq!(
            classified(Some(HeaderValue::from_bytes(b"Basic \xff").unwrap())).reason(),
            "invalid_header"
        );
    }

    #[test]
    fn accepted_carriers_preserve_the_token_without_debug_leakage() {
        let basic = base64::engine::general_purpose::STANDARD.encode("user:secret-token");
        let result = classified(Some(
            HeaderValue::from_str(&format!("bAsIc  {basic}")).unwrap(),
        ));
        assert_eq!(
            result,
            BasicCredentialsResult::Ok {
                username: "user".into(),
                password: "secret-token".into()
            }
        );
        assert!(!format!("{result:?}").contains("secret-token"));
        let result = classified(Some(HeaderValue::from_static("bEaReR  secret-token")));
        assert_eq!(
            result,
            BasicCredentialsResult::Bearer("secret-token".into())
        );
        assert!(!format!("{result:?}").contains("secret-token"));
    }

    #[test]
    fn canonical_case_single_space_strips_to_the_credential() {
        assert_eq!(
            strip_auth_scheme("Bearer tok", AuthScheme::Bearer),
            Some("tok")
        );
        assert_eq!(
            strip_auth_scheme("Basic Yjo=", AuthScheme::Basic),
            Some("Yjo=")
        );
    }

    #[test]
    fn every_case_spelling_yields_the_same_credential() {
        // The property is that case does not matter, so the assertion is
        // the equality of the outcomes rather than a literal per spelling.
        let canonical = strip_auth_scheme("Bearer tok", AuthScheme::Bearer);
        for spelling in ["bearer tok", "BEARER tok", "bEaReR tok"] {
            assert_eq!(
                strip_auth_scheme(spelling, AuthScheme::Bearer),
                canonical,
                "{spelling} disagrees with the canonical-case spelling"
            );
        }
        let canonical = strip_auth_scheme("Basic Yjo=", AuthScheme::Basic);
        for spelling in ["basic Yjo=", "BASIC Yjo=", "bAsIc Yjo="] {
            assert_eq!(
                strip_auth_scheme(spelling, AuthScheme::Basic),
                canonical,
                "{spelling} disagrees with the canonical-case spelling"
            );
        }
    }

    #[test]
    fn the_whole_sp_run_is_separator_not_credential() {
        // RFC 7235 §2.1 `1*SP`: more than one space separates just as one
        // does, and none of them reaches the credential.
        let canonical = strip_auth_scheme("Bearer tok", AuthScheme::Bearer);
        for spacing in ["Bearer  tok", "Bearer   tok", "bearer     tok"] {
            assert_eq!(
                strip_auth_scheme(spacing, AuthScheme::Bearer),
                canonical,
                "{spacing:?} disagrees with the single-space spelling"
            );
        }
    }

    #[test]
    fn a_different_scheme_does_not_satisfy_this_one() {
        // Not a prefix-free "anything goes": a scheme token that is not
        // the requested one carries no credential for it.
        assert_eq!(strip_auth_scheme("Digest tok", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("digest tok", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("Negotiate tok", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("Basic Yjo=", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("Bearer tok", AuthScheme::Basic), None);
    }

    #[test]
    fn a_scheme_token_that_merely_starts_with_the_scheme_is_not_it() {
        // `Bearerish` is a different token, not `Bearer` plus a
        // credential — the mandatory SP is what separates the two.
        assert_eq!(strip_auth_scheme("Bearerish tok", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("Bearer", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("", AuthScheme::Bearer), None);
        assert_eq!(strip_auth_scheme("Bear", AuthScheme::Bearer), None);
    }

    #[test]
    fn a_scheme_with_no_credential_after_it_strips_to_empty() {
        // `Some("")` rather than `None`: the scheme IS present, and
        // whether an empty credential is absent or malformed is each
        // caller's existing classification, not this function's.
        assert_eq!(strip_auth_scheme("Bearer ", AuthScheme::Bearer), Some(""));
        assert_eq!(strip_auth_scheme("Bearer   ", AuthScheme::Bearer), Some(""));
        assert_eq!(strip_auth_scheme("Basic ", AuthScheme::Basic), Some(""));
    }

    #[test]
    fn only_sp_is_a_separator() {
        // `1*SP` is literally spaces. A tab is not part of the separator,
        // so it stays in the credential for the caller to reject — and a
        // tab in the scheme position is not a separator at all.
        assert_eq!(
            strip_auth_scheme("Bearer \ttok", AuthScheme::Bearer),
            Some("\ttok")
        );
        assert_eq!(strip_auth_scheme("Bearer\ttok", AuthScheme::Bearer), None);
    }

    #[test]
    fn trailing_whitespace_in_the_credential_is_left_to_the_caller() {
        assert_eq!(
            strip_auth_scheme("Bearer tok ", AuthScheme::Bearer),
            Some("tok ")
        );
    }

    #[test]
    fn a_multibyte_leading_char_is_not_a_scheme() {
        // `split_at_checked` refuses a non-char-boundary split, so a
        // header whose first bytes are a multi-byte code point cannot
        // panic its way through the comparison.
        assert_eq!(strip_auth_scheme("Béarer tok", AuthScheme::Bearer), None);
        assert_eq!(
            strip_auth_scheme("日本語テキスト x", AuthScheme::Bearer),
            None
        );
    }

    #[test]
    fn scheme_tokens_render_in_their_registered_spelling() {
        // The canonical form the challenge builders emit; the inbound
        // comparison never requires it.
        assert_eq!(AuthScheme::Basic.token(), "Basic");
        assert_eq!(AuthScheme::Bearer.token(), "Bearer");
    }
}
