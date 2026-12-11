//! `HORT_NATS_URL` → the server address async-nats connects to, and the
//! credentials hort hands it separately.
//!
//! async-nats parses a URL's userinfo and does not send it: the `CONNECT`
//! message is built from `ConnectOptions`' auth fields alone, so
//! `nats://user:pass@host` connects with no credentials at all. hort
//! therefore takes the userinfo off the URL itself and passes it through
//! `ConnectOptions::user_and_password` / `ConnectOptions::token`.
//!
//! Two guarantees follow from doing that at this boundary:
//!
//! - **The secret lives in exactly two places** — [`NatsCredentials`] and
//!   the auth fields of the `ConnectOptions` it is applied to. The address
//!   async-nats receives is [`NatsUrl::server`], the same URL with its
//!   userinfo cleared, so no error and no log line of any library version
//!   can carry the credentials, and a failure's cause stays readable
//!   because only the userinfo is missing. [`NatsCredentials`]' `Debug`
//!   names the form, never the value, and [`NatsUrlError`] names the rule
//!   that was broken, never the input — its text reaches a start-up log.
//! - **A configured credential is never silently dropped, and an ambiguous
//!   one is never guessed.** The accepted forms are closed:
//!
//!   | userinfo                         | result                      |
//!   |----------------------------------|-----------------------------|
//!   | none (no `@` in the authority)   | no credentials              |
//!   | `user:pass@`, both non-empty     | user and password           |
//!   | `token@` — non-empty, no `:`     | token                       |
//!   | `user:@`                         | refused: empty password     |
//!   | `:pass@`                         | refused: empty username     |
//!   | `@`                              | refused: empty userinfo     |
//!
//!   Each value is percent-decoded exactly once, and one that does not
//!   decode to UTF-8 is refused rather than converted lossily. A URL with a
//!   query or fragment is refused because nkeys and credential files are
//!   real NATS mechanisms hort does not take from the URL, and a URL that
//!   looks like it configures one must not be accepted and ignored.
//!   A path other than `/` is refused because a NATS URL has none to
//!   configure, and because it is the shape an unencoded `/` inside a
//!   credential produces: the authority ends at that `/`, so the
//!   secret's first segment would become the host and the rest — with
//!   the real `@host:port` — the path, and the credential would be
//!   silently dropped while the address printed it whole. With the path
//!   refused, the address handed to async-nats is
//!   `scheme://host[:port]` (and at most a trailing `/`), which is what
//!   lets its `Debug` and the library's own connect log print it.
//!   An ASCII control character anywhere is refused because `url`
//!   strips a tab, line feed or carriage return before it parses while
//!   the userinfo here is read from the string as written, so the two
//!   readings would disagree — `tok<LF>@host` would send a token the
//!   operator did not write. Ambiguous, so refused rather than guessed.
//!   `ws://` / `wss://` are refused because this crate builds async-nats
//!   without its WebSocket transport, so the library would refuse them at
//!   connect anyway — refusing here moves that to start, where an operator
//!   reads it.
//!
//! The structure of the userinfo is read from the URL as written, not from
//! `url::Url`: the `url` crate normalises `user:@host` to `user@host` and
//! drops an empty `@host` userinfo, so after parsing, the empty-password
//! form is indistinguishable from the token form and the empty userinfo
//! from none at all.

use std::borrow::Cow;
use std::fmt;

use async_nats::{ConnectOptions, ServerAddr};
use percent_encoding::percent_decode_str;
use url::Url;

/// `HORT_NATS_URL`, parsed: the address async-nats connects to (userinfo
/// cleared) and the credentials taken from that userinfo.
pub struct NatsUrl {
    server: ServerAddr,
    credentials: NatsCredentials,
}

impl NatsUrl {
    /// The address handed to async-nats: the configured URL with its
    /// userinfo cleared and everything else as written.
    pub fn server(&self) -> &ServerAddr {
        &self.server
    }

    /// The credentials the configured URL's userinfo carried.
    pub fn credentials(&self) -> &NatsCredentials {
        &self.credentials
    }
}

impl fmt::Debug for NatsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatsUrl")
            .field("server", &self.server.as_url_str())
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// The credentials of a `HORT_NATS_URL`. Opaque on purpose: nothing outside
/// this crate reads the values, and its `Debug` prints the
/// [`CredentialForm`] only.
pub struct NatsCredentials(Credentials);

enum Credentials {
    None,
    UserAndPassword { user: String, password: String },
    Token(String),
}

/// Which form of credentials a URL carried — the only thing about them that
/// may be printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialForm {
    /// No userinfo.
    None,
    /// `user:password@`.
    UserAndPassword,
    /// `token@`.
    Token,
}

impl NatsCredentials {
    /// The form of the credentials, without their values.
    pub fn form(&self) -> CredentialForm {
        match self.0 {
            Credentials::None => CredentialForm::None,
            Credentials::UserAndPassword { .. } => CredentialForm::UserAndPassword,
            Credentials::Token(_) => CredentialForm::Token,
        }
    }

    /// Set the credentials on `options`' auth fields — the only path by
    /// which they reach the `CONNECT` message.
    pub(crate) fn apply(&self, options: ConnectOptions) -> ConnectOptions {
        match &self.0 {
            Credentials::None => options,
            Credentials::UserAndPassword { user, password } => {
                options.user_and_password(user.clone(), password.clone())
            }
            Credentials::Token(token) => options.token(token.clone()),
        }
    }
}

impl fmt::Debug for NatsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NatsCredentials({:?})", self.form())
    }
}

/// Why a `HORT_NATS_URL` cannot be honoured. Every variant names a rule and
/// none carries any part of the input, so the message is safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NatsUrlError {
    /// Not a URL. `url::ParseError` describes the defect, not the input.
    InvalidUrl(url::ParseError),
    /// A scheme other than `nats` / `tls` (or `ws` / `wss`).
    UnsupportedScheme,
    /// `ws://` or `wss://`.
    WebSocket,
    /// A non-empty query or fragment.
    QueryOrFragment,
    /// A path other than `""` or `"/"`.
    Path,
    /// An ASCII control character anywhere in the value.
    ControlCharacter,
    /// An `@` with nothing before it.
    EmptyUserinfo,
    /// `:pass@`.
    EmptyUsername,
    /// `user:@`.
    EmptyPassword,
    /// A userinfo value that does not percent-decode to UTF-8.
    NotUtf8,
}

impl fmt::Display for NatsUrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(e) => write!(f, "not a valid NATS URL: {e}"),
            Self::UnsupportedScheme => f.write_str("the scheme must be nats:// or tls://"),
            Self::WebSocket => f.write_str(
                "ws:// and wss:// are not supported (this build of the NATS client has no \
                 WebSocket transport); use nats:// or tls://",
            ),
            Self::QueryOrFragment => f.write_str(
                "a query or fragment is not accepted: credentials are taken from the userinfo \
                 only (user:password@ or token@); nkeys and credential files are not supported",
            ),
            Self::Path => f.write_str(
                "a path is not accepted: the URL is scheme://[userinfo@]host[:port] with nothing \
                 after the port; a '/' inside a credential is written %2F",
            ),
            Self::ControlCharacter => f.write_str(
                "the value contains a control character (a tab, a line break or another \
                 non-printing character); remove it, and percent-encode a character that belongs \
                 in a credential",
            ),
            Self::EmptyUserinfo => f.write_str(
                "the userinfo before '@' is empty; write user:password@ or token@, or drop the '@'",
            ),
            Self::EmptyUsername => f.write_str(
                "the userinfo has a password but an empty username; write user:password@, or \
                 token@ for a token",
            ),
            Self::EmptyPassword => f.write_str(
                "the userinfo has a ':' but an empty password; write user:password@, or token@ \
                 (without ':') for a token",
            ),
            Self::NotUtf8 => f.write_str("the userinfo does not percent-decode to UTF-8"),
        }
    }
}

impl std::error::Error for NatsUrlError {}

/// Parse `HORT_NATS_URL` into the address async-nats connects to and the
/// credentials hort passes it separately. See the module documentation for
/// the accepted forms.
///
/// A value without `://` is read as `nats://<value>`, the rule async-nats'
/// own `ServerAddr` parse applies — so `broker:4222` stays a valid
/// configuration.
pub fn parse_nats_url(raw: &str) -> Result<NatsUrl, NatsUrlError> {
    // Before anything reads the string: every split below is of the value
    // as written, and `url` would read a different one.
    if raw.chars().any(|c| c.is_ascii_control()) {
        return Err(NatsUrlError::ControlCharacter);
    }
    let written: Cow<'_, str> = if raw.contains("://") {
        Cow::Borrowed(raw)
    } else {
        Cow::Owned(format!("nats://{raw}"))
    };
    // Before `Url::parse`, on the string as written, so that a password
    // whose `/` is followed by something that is not a port number is
    // refused for the rule it broke rather than as an invalid port.
    if !matches!(written_path(&written), "" | "/") {
        return Err(NatsUrlError::Path);
    }
    let mut url = Url::parse(&written).map_err(NatsUrlError::InvalidUrl)?;
    if url.query().is_some_and(|q| !q.is_empty()) || url.fragment().is_some_and(|f| !f.is_empty()) {
        return Err(NatsUrlError::QueryOrFragment);
    }
    let credentials = credentials_from(written_userinfo(&written))?;

    // Clear the userinfo. Both setters refuse only a URL without a host —
    // `nats://` parses with none (`Url::parse` itself refuses userinfo
    // without a host) — and a URL without a host names no server to
    // connect to, so it is refused as the empty host it is. Never discard
    // this error: a URL that kept its userinfo must not reach async-nats.
    url.set_password(None)
        .and_then(|()| url.set_username(""))
        .map_err(|()| NatsUrlError::InvalidUrl(url::ParseError::EmptyHost))?;

    let server = ServerAddr::from_url(url).map_err(|_| NatsUrlError::UnsupportedScheme)?;
    if server.is_websocket() {
        return Err(NatsUrlError::WebSocket);
    }
    Ok(NatsUrl {
        server,
        credentials: NatsCredentials(credentials),
    })
}

/// The written value after `scheme://`, split where the authority ends:
/// at the first `/`, `?` or `#` (the delimiters of a non-special scheme,
/// which `nats` and `tls` are). The second half starts at that delimiter,
/// or is empty.
fn split_authority(written: &str) -> (&str, &str) {
    let after_scheme = written.split_once("://").map_or(written, |(_, rest)| rest);
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme.split_at(end)
}

/// The userinfo exactly as written: everything before the last `@` of the
/// authority. `None` when the authority has no `@`.
fn written_userinfo(written: &str) -> Option<&str> {
    let (authority, _) = split_authority(written);
    authority.rsplit_once('@').map(|(userinfo, _host)| userinfo)
}

/// The path exactly as written: from the end of the authority up to the
/// first `?` or `#`. Empty when there is none.
fn written_path(written: &str) -> &str {
    let (_, rest) = split_authority(written);
    let end = rest.find(['?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

fn credentials_from(userinfo: Option<&str>) -> Result<Credentials, NatsUrlError> {
    let Some(userinfo) = userinfo else {
        return Ok(Credentials::None);
    };
    if userinfo.is_empty() {
        return Err(NatsUrlError::EmptyUserinfo);
    }
    match userinfo.split_once(':') {
        None => Ok(Credentials::Token(decode_once(userinfo)?)),
        Some(("", _)) => Err(NatsUrlError::EmptyUsername),
        Some((_, "")) => Err(NatsUrlError::EmptyPassword),
        Some((user, password)) => Ok(Credentials::UserAndPassword {
            user: decode_once(user)?,
            password: decode_once(password)?,
        }),
    }
}

/// Percent-decode one userinfo component, exactly once. The operator's
/// secret is the decoded value; `%2540` is `%40`, not `@`.
fn decode_once(component: &str) -> Result<String, NatsUrlError> {
    percent_decode_str(component)
        .decode_utf8()
        .map(Cow::into_owned)
        .map_err(|_| NatsUrlError::NotUtf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> NatsUrl {
        parse_nats_url(raw).unwrap_or_else(|e| panic!("{raw:?} must parse, got: {e}"))
    }

    fn user_and_password(url: &NatsUrl) -> (&str, &str) {
        match &url.credentials.0 {
            Credentials::UserAndPassword { user, password } => (user, password),
            _ => panic!("expected user and password, got {:?}", url.credentials),
        }
    }

    fn token(url: &NatsUrl) -> &str {
        match &url.credentials.0 {
            Credentials::Token(token) => token,
            _ => panic!("expected a token, got {:?}", url.credentials),
        }
    }

    // -- accepted forms ------------------------------------------------------

    #[test]
    fn no_userinfo_is_no_credentials_and_the_url_is_unchanged() {
        let url = parse("nats://broker.example:4222");
        assert_eq!(url.credentials().form(), CredentialForm::None);
        assert_eq!(url.server().as_url_str(), "nats://broker.example:4222");
    }

    #[test]
    fn user_and_password_form() {
        let url = parse("nats://hort:s3cret@broker:4222");
        assert_eq!(url.credentials().form(), CredentialForm::UserAndPassword);
        assert_eq!(user_and_password(&url), ("hort", "s3cret"));
    }

    #[test]
    fn token_form() {
        let url = parse("nats://t0ken@broker:4222");
        assert_eq!(url.credentials().form(), CredentialForm::Token);
        assert_eq!(token(&url), "t0ken");
    }

    #[test]
    fn tls_scheme_is_accepted_and_kept() {
        let url = parse("tls://hort:s3cret@broker:4222");
        assert_eq!(url.server().as_url_str(), "tls://broker:4222");
        assert!(url.server().tls_required());
    }

    /// The scheme-less form async-nats' own parse accepts stays accepted,
    /// and resolves to the same address that parse produces.
    #[test]
    fn a_value_without_a_scheme_is_read_as_nats() {
        let url = parse("broker:4222");
        let library: ServerAddr = "broker:4222".parse().expect("async-nats parses it");
        assert_eq!(url.server(), &library);
        assert_eq!(url.server().as_url_str(), "nats://broker:4222");

        let url = parse("hort:s3cret@broker:4222");
        assert_eq!(user_and_password(&url), ("hort", "s3cret"));
        assert_eq!(url.server().as_url_str(), "nats://broker:4222");
    }

    /// An empty `?` or `#` configures nothing, so it is not refused.
    #[test]
    fn an_empty_query_or_fragment_is_accepted() {
        assert_eq!(
            parse("nats://broker?").credentials().form(),
            CredentialForm::None
        );
        assert_eq!(
            parse("nats://broker#").credentials().form(),
            CredentialForm::None
        );
    }

    /// A trailing `/` is the empty path, so it is accepted — and it is
    /// the only path that is.
    #[test]
    fn a_trailing_slash_is_accepted() {
        let url = parse("nats://hort:s3cret@broker:4222/");
        assert_eq!(user_and_password(&url), ("hort", "s3cret"));
        assert_eq!(url.server().as_url_str(), "nats://broker:4222/");
        assert_eq!(parse("broker/").server().as_url_str(), "nats://broker/");
        assert_eq!(
            parse("nats://broker/?").server().as_url_str(),
            "nats://broker/?"
        );
    }

    // -- decoding, exactly once ----------------------------------------------

    #[test]
    fn reserved_characters_are_decoded_once() {
        let url = parse("nats://us%40er%3Ax:p%25w%3Ad%40@broker");
        assert_eq!(user_and_password(&url), ("us@er:x", "p%w:d@"));
        assert_eq!(token(&parse("nats://t%40k%3An%25@broker")), "t@k:n%");
    }

    /// `%2540` is `%40` after one decode and `@` after two.
    #[test]
    fn a_double_encoded_value_is_decoded_once() {
        let url = parse("nats://hort:pw%2540x@broker");
        assert_eq!(user_and_password(&url).1, "pw%40x");
    }

    /// A second, unencoded `:` belongs to the password, and an unencoded
    /// `@` before the last one belongs to the userinfo — the split `url`
    /// itself applies.
    #[test]
    fn the_first_colon_and_the_last_at_sign_delimit() {
        let url = parse("nats://hort:a:b@c@broker");
        assert_eq!(user_and_password(&url), ("hort", "a:b@c"));
        assert_eq!(url.server().as_url_str(), "nats://broker");
    }

    #[test]
    fn non_ascii_survives_with_or_without_encoding() {
        assert_eq!(token(&parse("nats://t%C3%B6ken@broker")), "töken");
        assert_eq!(token(&parse("nats://töken@broker")), "töken");
    }

    // -- the sanitized address -------------------------------------------------

    /// The URL handed to async-nats is a returned value a test reads: the
    /// configured URL with the userinfo — raw and encoded — gone, and
    /// everything else as written.
    #[test]
    fn the_server_address_carries_no_userinfo() {
        let url = parse("nats://topsecretuser:top%73ecretpass@broker.example:4223");
        assert_eq!(url.server().as_url_str(), "nats://broker.example:4223");
        assert_eq!(url.server().username(), None);
        assert_eq!(url.server().password(), None);
        assert_eq!(url.server().host(), "broker.example");
        assert_eq!(url.server().port(), 4223);

        let url = parse("nats://topsecrettoken@broker.example");
        assert_eq!(url.server().as_url_str(), "nats://broker.example");
        assert_eq!(url.server().username(), None);
    }

    /// IPv6 survives: the address is the URL with the userinfo cleared, not
    /// one rebuilt from `host()` (which drops the brackets).
    #[test]
    fn an_ipv6_address_survives_the_round_trip() {
        let url = parse("nats://hort:s3cret@[::1]:4222");
        assert_eq!(url.server().as_url_str(), "nats://[::1]:4222");
        assert_eq!(url.server().host(), "::1");
        assert_eq!(url.server().port(), 4222);
        assert_eq!(user_and_password(&url), ("hort", "s3cret"));
    }

    // -- no value in any printable form -----------------------------------------

    const SECRETS: [&str; 4] = [
        "topsecretuser",
        "topsecretpass",
        "top%73ecretuser",
        "top%73ecretpass",
    ];

    fn assert_no_secret(text: &str) {
        for secret in SECRETS {
            assert!(
                !text.contains(secret) && !text.contains("topsecret"),
                "{secret:?} leaked into {text:?}"
            );
        }
    }

    /// `Debug` names the form and nothing else — of the credentials and of
    /// the parsed URL that holds them.
    #[test]
    fn debug_names_the_form_never_the_value() {
        let url = parse("nats://topsecretuser:top%73ecretpass@broker");
        assert_eq!(
            format!("{:?}", url.credentials()),
            "NatsCredentials(UserAndPassword)"
        );
        let debug = format!("{url:?}");
        assert_no_secret(&debug);
        assert_eq!(
            debug,
            "NatsUrl { server: \"nats://broker\", credentials: NatsCredentials(UserAndPassword) }"
        );

        let url = parse("nats://topsecretpass@broker");
        assert_eq!(format!("{:?}", url.credentials()), "NatsCredentials(Token)");
        let url = parse("nats://broker");
        assert_eq!(format!("{:?}", url.credentials()), "NatsCredentials(None)");
    }

    // -- refused forms -------------------------------------------------------

    fn refused(raw: &str) -> NatsUrlError {
        match parse_nats_url(raw) {
            Ok(url) => panic!("{raw:?} must be refused, parsed as {url:?}"),
            Err(e) => {
                assert_no_secret(&e.to_string());
                assert_no_secret(&format!("{e:?}"));
                e
            }
        }
    }

    #[test]
    fn a_user_with_an_empty_password_is_refused() {
        assert_eq!(
            refused("nats://topsecretuser:@broker"),
            NatsUrlError::EmptyPassword
        );
        assert_eq!(
            refused("nats://top%73ecretuser:@broker"),
            NatsUrlError::EmptyPassword
        );
        assert!(NatsUrlError::EmptyPassword
            .to_string()
            .contains("empty password"));
    }

    #[test]
    fn a_password_with_an_empty_username_is_refused() {
        assert_eq!(
            refused("nats://:topsecretpass@broker"),
            NatsUrlError::EmptyUsername
        );
        assert_eq!(refused("nats://:@broker"), NatsUrlError::EmptyUsername);
        assert!(NatsUrlError::EmptyUsername
            .to_string()
            .contains("empty username"));
    }

    #[test]
    fn an_empty_userinfo_is_refused() {
        assert_eq!(refused("nats://@broker"), NatsUrlError::EmptyUserinfo);
        assert!(NatsUrlError::EmptyUserinfo.to_string().contains("empty"));
    }

    #[test]
    fn a_value_that_does_not_decode_to_utf8_is_refused() {
        assert_eq!(
            refused("nats://topsecretuser:topsecretpass%FF@broker"),
            NatsUrlError::NotUtf8
        );
        assert_eq!(
            refused("nats://topsecretuser%FF:topsecretpass@broker"),
            NatsUrlError::NotUtf8
        );
        assert_eq!(
            refused("nats://topsecretpass%C3@broker"),
            NatsUrlError::NotUtf8
        );
        assert!(NatsUrlError::NotUtf8.to_string().contains("UTF-8"));
    }

    #[test]
    fn a_query_or_fragment_is_refused_naming_nkeys_and_credential_files() {
        for raw in [
            "nats://topsecretuser:topsecretpass@broker?creds=/etc/nats.creds",
            "nats://broker?nkey=topsecretpass",
            "nats://topsecretuser:topsecretpass@broker#topsecretpass",
        ] {
            assert_eq!(refused(raw), NatsUrlError::QueryOrFragment, "{raw}");
        }
        let message = NatsUrlError::QueryOrFragment.to_string();
        assert!(message.contains("nkeys") && message.contains("credential files"));
    }

    const PATH_MESSAGE: &str = "a path is not accepted: the URL is \
                                scheme://[userinfo@]host[:port] with nothing after the port; \
                                a '/' inside a credential is written %2F";

    /// A path is refused, whatever it holds: a NATS URL has none, and the
    /// `@` in it is not userinfo — it is what a credential with an
    /// unencoded `/` looks like once the authority has ended at that `/`.
    #[test]
    fn a_path_is_refused_and_an_at_sign_in_it_is_not_read_as_userinfo() {
        for raw in [
            "nats://broker:4222/a@b",
            "nats://broker/x",
            "nats://hort:s3cret@broker:4222/anything",
            "nats://broker//",
            "nats://broker/%2F",
        ] {
            assert_eq!(refused(raw), NatsUrlError::Path, "{raw}");
        }
        assert_eq!(NatsUrlError::Path.to_string(), PATH_MESSAGE);
    }

    /// The inputs an unencoded `/` inside a credential, or a mistyped
    /// separator, actually produces. Each used to be accepted with the
    /// credential dropped and the secret in the address; each is now
    /// refused by the path rule, whose message names the rule and the
    /// `%2F` spelling and carries nothing of the input — `refused` checks
    /// the secret is absent from both `Display` and `Debug`.
    #[test]
    fn a_slash_inside_a_credential_is_refused_by_the_path_rule() {
        for raw in [
            // A token containing `/`: its first segment would be the host.
            "nats://topsecret/token@broker:4222",
            // A password containing `/` after a numeric segment: that
            // segment would be the port.
            "nats://hort:8443/topsecretpass@broker:4222",
            // ... and after a non-numeric one, which `url` alone would
            // report as an invalid port number.
            "nats://hort:topsecret/pass@broker:4222",
            // An empty segment before the `/`.
            "nats://hort:/topsecretpass@broker:4222",
            // One slash of `://` missing.
            "nats:/topsecretpass@broker:4222",
            // The colon of `://` missing.
            "nats//hort:topsecretpass@broker:4222",
            // A comma-separated server list, which is one URL here.
            "nats://hort:topsecretpass@h1,nats://h2",
        ] {
            let e = refused(raw);
            assert_eq!(e, NatsUrlError::Path, "{raw}");
            assert_eq!(e.to_string(), PATH_MESSAGE, "{raw}");
        }
    }

    /// No accepted value hands async-nats an address with a path, so
    /// nothing of a credential can reach it through one.
    #[test]
    fn the_server_address_never_carries_a_path() {
        for raw in [
            "nats://broker",
            "nats://broker/",
            "broker:4222/",
            "tls://hort:s3cret@broker:4222/",
            "nats://t0ken@[::1]:4222/?",
        ] {
            let address = Url::parse(parse(raw).server().as_url_str()).expect("a URL");
            assert!(matches!(address.path(), "" | "/"), "{raw}: {address}");
        }
    }

    const CONTROL_MESSAGE: &str = "the value contains a control character (a tab, a line \
                                   break or another non-printing character); remove it, and \
                                   percent-encode a character that belongs in a credential";

    /// `url` strips a tab, LF or CR before parsing, and the userinfo here
    /// is read as written: `topsecret<LF>@broker` would send a token
    /// `url` does not see. Every ASCII control character is refused,
    /// wherever it stands, before either reading happens.
    #[test]
    fn a_control_character_anywhere_is_refused() {
        for raw in [
            "nats://topsecrettoken\n@broker:4222",
            "nats://topsecretuser\t:topsecretpass@broker",
            "nats://topsecretuser:topsecretpass\r@broker",
            "nats://topsecretpass@bro\nker",
            "nats://topsecretpass@broker:4222\n",
            "\tnats://broker",
            "nats://topsecretpass\u{0}@broker",
            "nats://topsecretpass\u{7f}@broker",
            // Ahead of the path rule: the control character is the defect.
            "nats://topsecret\n/token@broker",
        ] {
            let e = refused(raw);
            assert_eq!(e, NatsUrlError::ControlCharacter, "{raw:?}");
            assert_eq!(e.to_string(), CONTROL_MESSAGE, "{raw:?}");
        }
    }

    #[test]
    fn websocket_schemes_are_refused() {
        assert_eq!(
            refused("ws://topsecretuser:topsecretpass@broker"),
            NatsUrlError::WebSocket
        );
        assert_eq!(
            refused("wss://topsecretpass@broker"),
            NatsUrlError::WebSocket
        );
        assert!(NatsUrlError::WebSocket.to_string().contains("WebSocket"));
    }

    #[test]
    fn other_schemes_are_refused_without_echoing_the_scheme() {
        assert_eq!(
            refused("https://topsecretuser:topsecretpass@broker"),
            NatsUrlError::UnsupportedScheme
        );
        // A secret typed into the scheme position is not echoed either.
        assert_eq!(
            refused("topsecretpass://broker"),
            NatsUrlError::UnsupportedScheme
        );
        assert_eq!(
            NatsUrlError::UnsupportedScheme.to_string(),
            "the scheme must be nats:// or tls://"
        );
    }

    #[test]
    fn a_value_that_is_not_a_url_is_refused_naming_the_defect() {
        let e = refused("nats://topsecretuser:topsecretpass@broker:notaport");
        assert_eq!(e, NatsUrlError::InvalidUrl(url::ParseError::InvalidPort));
        assert_eq!(e.to_string(), "not a valid NATS URL: invalid port number");
        assert_eq!(
            refused("nats://topsecretuser:topsecretpass@"),
            NatsUrlError::InvalidUrl(url::ParseError::EmptyHost)
        );
        // No host and no userinfo: `Url::parse` accepts it, the userinfo
        // setters do not, and there is no server to connect to.
        assert_eq!(
            refused("nats://"),
            NatsUrlError::InvalidUrl(url::ParseError::EmptyHost)
        );
        assert_eq!(
            NatsUrlError::InvalidUrl(url::ParseError::EmptyHost).to_string(),
            "not a valid NATS URL: empty host"
        );
    }
}
