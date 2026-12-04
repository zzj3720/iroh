//! `access.signed_token`: admits clients presenting a token an issuer signed for their endpoint.
//!
//! The token is a compact JWS (a JWT) signed with Ed25519 (`alg: EdDSA`) by one of the configured
//! keys. Its `sub` names the endpoint id it was issued for, which must be the endpoint id the relay
//! handshake proved for this connection, so a token copied off one client is of no use to another.
//! `exp` bounds it in time. The token is read as the shared token is ([`ClientRequest::auth_token`]:
//! an `Authorization: Bearer` header, or a `?token=` query parameter where a browser cannot set
//! headers).
//!
//! Nothing is asked of the issuer while a client connects: the relay verifies on its own, so it
//! keeps admitting clients while the issuer is unreachable.
//!
//! With `enforce = false` every client is admitted and the outcome only counted
//! (`access_token_valid`, `access_token_missing`, `access_token_invalid`), to see how many clients
//! carry a token before enforcing it.

use std::{
    sync::{Arc, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use iroh_base::{EndpointId, PublicKey, Signature};
use iroh_relay::server::{Access, AccessControl, ClientRequest, Metrics};
use n0_error::{AnyError, Result, bail_any};
use serde::{Deserialize, Serialize};
use tracing::debug;

/// Longest token looked at; anything longer is invalid without being decoded.
const MAX_TOKEN_LEN: usize = 4096;
/// How far the relay's clock may be off from the issuer's, for `exp` and `nbf`.
const LEEWAY_SECS: u64 = 60;

/// The `access.signed_token` table of the config file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedTokenConfig {
    /// The issuer's Ed25519 public keys: each base64url (a JWK's `x`) or hex. A token signed by
    /// any of them verifies, so a new key can be added before the issuer signs with it.
    pub(crate) keys: Vec<String>,
    /// The `iss` a token must name, when set.
    #[serde(default)]
    pub(crate) issuer: Option<String>,
    /// The `typ` header a token must carry, when set (keeps tokens of other kinds the issuer signs
    /// with the same key from being taken for relay tokens).
    #[serde(default)]
    pub(crate) typ: Option<String>,
    /// Deny clients without a valid token. When `false`, admit them and only count them.
    #[serde(default = "enforce_default")]
    pub(crate) enforce: bool,
}

fn enforce_default() -> bool {
    true
}

/// Where the counters go once the server runs ([`count_into`]).
static METRICS: OnceLock<Arc<Metrics>> = OnceLock::new();

/// Counts the outcomes in the running server's metrics.
pub(crate) fn count_into(metrics: Arc<Metrics>) {
    let _ = METRICS.set(metrics);
}

/// What a client's token came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Valid,
    Missing,
    Invalid(&'static str),
}

/// The configured access control.
#[derive(Debug)]
pub(crate) struct SignedTokenAccess {
    keys: Vec<PublicKey>,
    issuer: Option<String>,
    typ: Option<String>,
    enforce: bool,
}

impl SignedTokenAccess {
    pub(crate) fn new(config: SignedTokenConfig) -> Result<Self> {
        if config.keys.is_empty() {
            bail_any!("access.signed_token.keys must name at least one key");
        }
        let keys = config
            .keys
            .iter()
            .map(|key| parse_key(key))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            keys,
            issuer: config.issuer,
            typ: config.typ,
            enforce: config.enforce,
        })
    }

    /// What `token`, presented by `endpoint`, comes to at `now` (seconds since the epoch).
    pub(crate) fn verdict(&self, token: Option<&str>, endpoint: EndpointId, now: u64) -> Verdict {
        let Some(token) = token else {
            return Verdict::Missing;
        };
        match self.check(token, endpoint, now) {
            Ok(()) => Verdict::Valid,
            Err(why) => Verdict::Invalid(why),
        }
    }

    fn check(&self, token: &str, endpoint: EndpointId, now: u64) -> Result<(), &'static str> {
        if token.len() > MAX_TOKEN_LEN {
            return Err("too long");
        }
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("not a compact JWS");
        };
        let header: Header = decode_json(header).ok_or("header")?;
        if header.alg != "EdDSA" {
            return Err("alg");
        }
        if let Some(typ) = &self.typ
            && header.typ.as_deref() != Some(typ.as_str())
        {
            return Err("typ");
        }
        let signature: [u8; Signature::LENGTH] = decode(signature)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or("signature encoding")?;
        let signature = Signature::from_bytes(&signature);
        // The signed message is the encoded header and payload as sent, with the dot between.
        let signed = &token.as_bytes()[..header_and_payload_len(token)];
        if !self
            .keys
            .iter()
            .any(|key| key.verify(signed, &signature).is_ok())
        {
            return Err("signature");
        }
        let claims: Claims = decode_json(payload).ok_or("claims")?;
        let subject: EndpointId = claims.sub.parse().map_err(|_| "sub")?;
        if subject != endpoint {
            return Err("issued for another endpoint");
        }
        if claims.exp.saturating_add(LEEWAY_SECS) <= now {
            return Err("expired");
        }
        if let Some(nbf) = claims.nbf
            && nbf > now.saturating_add(LEEWAY_SECS)
        {
            return Err("not yet valid");
        }
        if let Some(issuer) = &self.issuer
            && claims.iss.as_deref() != Some(issuer.as_str())
        {
            return Err("iss");
        }
        Ok(())
    }
}

impl AccessControl for SignedTokenAccess {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let endpoint = request.endpoint_id();
        let verdict = self.verdict(request.auth_token().as_deref(), endpoint, now);
        let metrics = METRICS.get();
        match verdict {
            Verdict::Valid => {
                if let Some(m) = metrics {
                    m.access_token_valid.inc();
                }
                return Access::Allow;
            }
            Verdict::Missing => {
                if let Some(m) = metrics {
                    m.access_token_missing.inc();
                }
            }
            Verdict::Invalid(why) => {
                debug!(endpoint = %endpoint.fmt_short(), why, "relay access token did not verify");
                if let Some(m) = metrics {
                    m.access_token_invalid.inc();
                }
            }
        }
        if !self.enforce {
            return Access::Allow;
        }
        if let Some(m) = metrics {
            m.access_token_denied.inc();
        }
        Access::Deny { reason: None }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iss: Option<String>,
}

fn header_and_payload_len(token: &str) -> usize {
    token.rfind('.').unwrap_or(token.len())
}

fn decode(part: &str) -> Option<Vec<u8>> {
    data_encoding::BASE64URL_NOPAD.decode(part.as_bytes()).ok()
}

fn decode_json<T: for<'de> Deserialize<'de>>(part: &str) -> Option<T> {
    serde_json::from_slice(&decode(part)?).ok()
}

fn parse_key(key: &str) -> Result<PublicKey> {
    let bytes = if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(key.as_bytes())
            .ok()
    } else {
        decode(key)
    };
    let Some(bytes) = bytes.and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        bail_any!(
            "access.signed_token.keys: {key:?} is not a 32-byte Ed25519 key (base64url or hex)"
        );
    };
    PublicKey::from_bytes(&bytes).map_err(|err| {
        AnyError::from_std(err).context(format!("access.signed_token.keys: {key:?}"))
    })
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;

    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn encode(bytes: &[u8]) -> String {
        data_encoding::BASE64URL_NOPAD.encode(bytes)
    }

    fn sign(issuer: &SecretKey, header: &str, claims: &str) -> String {
        let signed = format!(
            "{}.{}",
            encode(header.as_bytes()),
            encode(claims.as_bytes())
        );
        let signature = issuer.sign(signed.as_bytes());
        format!("{signed}.{}", encode(&signature.to_bytes()))
    }

    fn token(issuer: &SecretKey, sub: impl std::fmt::Display, exp: u64) -> String {
        sign(
            issuer,
            r#"{"alg":"EdDSA","typ":"stillfail-relay+jwt","kid":"grant-1"}"#,
            &format!(
                r#"{{"iss":"stillfail-cloud","sub":"{sub}","iat":{NOW},"exp":{exp},"acc":"a1"}}"#
            ),
        )
    }

    fn access(issuer: &SecretKey, enforce: bool) -> SignedTokenAccess {
        SignedTokenAccess::new(SignedTokenConfig {
            keys: vec![encode(issuer.public().as_bytes())],
            issuer: Some("stillfail-cloud".into()),
            typ: Some("stillfail-relay+jwt".into()),
            enforce,
        })
        .unwrap()
    }

    #[test]
    fn a_token_for_this_endpoint_verifies() {
        let issuer = SecretKey::from_bytes(&[1; 32]);
        let client = SecretKey::from_bytes(&[2; 32]).public();
        let access = access(&issuer, true);
        let t = token(&issuer, client, NOW + 3600);
        assert_eq!(access.verdict(Some(&t), client, NOW), Verdict::Valid);
        // The endpoint id in base32 names the same endpoint.
        let t = token(
            &issuer,
            data_encoding::BASE32_NOPAD
                .encode(client.as_bytes())
                .to_lowercase(),
            NOW + 3600,
        );
        assert_eq!(access.verdict(Some(&t), client, NOW), Verdict::Valid);
    }

    #[test]
    fn anything_else_does_not() {
        let issuer = SecretKey::from_bytes(&[1; 32]);
        let stranger = SecretKey::from_bytes(&[3; 32]);
        let client = SecretKey::from_bytes(&[2; 32]).public();
        let other = SecretKey::from_bytes(&[4; 32]).public();
        let access = access(&issuer, true);
        let invalid = |t: &str| matches!(access.verdict(Some(t), client, NOW), Verdict::Invalid(_));

        assert_eq!(access.verdict(None, client, NOW), Verdict::Missing);
        assert!(
            invalid(&token(&stranger, client, NOW + 3600)),
            "signed by another key"
        );
        assert!(
            invalid(&token(&issuer, other, NOW + 3600)),
            "issued for another endpoint"
        );
        assert!(
            invalid(&token(&issuer, client, NOW - LEEWAY_SECS)),
            "expired"
        );
        assert!(
            !invalid(&token(&issuer, client, NOW - LEEWAY_SECS + 1)),
            "within the leeway"
        );
        assert!(invalid("x.y.z"));
        assert!(invalid("garbage"));
        assert!(invalid(&"a".repeat(MAX_TOKEN_LEN + 1)));
        let other_typ = sign(
            &issuer,
            r#"{"alg":"EdDSA","typ":"stillfail-member+jwt"}"#,
            &format!(
                r#"{{"iss":"stillfail-cloud","sub":"{client}","exp":{}}}"#,
                NOW + 3600
            ),
        );
        assert!(invalid(&other_typ), "a token of another kind");
        let other_iss = sign(
            &issuer,
            r#"{"alg":"EdDSA","typ":"stillfail-relay+jwt"}"#,
            &format!(
                r#"{{"iss":"someone","sub":"{client}","exp":{}}}"#,
                NOW + 3600
            ),
        );
        assert!(invalid(&other_iss), "another issuer");
        let early = sign(
            &issuer,
            r#"{"alg":"EdDSA","typ":"stillfail-relay+jwt"}"#,
            &format!(
                r#"{{"iss":"stillfail-cloud","sub":"{client}","nbf":{},"exp":{}}}"#,
                NOW + 3600,
                NOW + 7200
            ),
        );
        assert!(invalid(&early), "not yet valid");
        let none = sign(
            &issuer,
            r#"{"alg":"none","typ":"stillfail-relay+jwt"}"#,
            &format!(
                r#"{{"iss":"stillfail-cloud","sub":"{client}","exp":{}}}"#,
                NOW + 3600
            ),
        );
        assert!(invalid(&none), "alg none");
        // A payload swapped under a valid signature.
        let t = token(&issuer, client, NOW + 3600);
        let mut parts: Vec<&str> = t.split('.').collect();
        let swapped = encode(
            format!(
                r#"{{"iss":"stillfail-cloud","sub":"{client}","exp":{}}}"#,
                NOW + 99999
            )
            .as_bytes(),
        );
        parts[1] = &swapped;
        assert!(invalid(&parts.join(".")), "tampered payload");
    }

    #[test]
    fn any_listed_key_verifies() {
        let old = SecretKey::from_bytes(&[1; 32]);
        let new = SecretKey::from_bytes(&[5; 32]);
        let client = SecretKey::from_bytes(&[2; 32]).public();
        let access = SignedTokenAccess::new(SignedTokenConfig {
            keys: vec![
                encode(old.public().as_bytes()),
                data_encoding::HEXLOWER.encode(new.public().as_bytes()),
            ],
            issuer: None,
            typ: None,
            enforce: true,
        })
        .unwrap();
        assert_eq!(
            access.verdict(Some(&token(&old, client, NOW + 1)), client, NOW),
            Verdict::Valid
        );
        assert_eq!(
            access.verdict(Some(&token(&new, client, NOW + 1)), client, NOW),
            Verdict::Valid
        );
    }

    #[test]
    fn keys_are_checked_at_startup() {
        let config = |keys: Vec<&str>| SignedTokenConfig {
            keys: keys.into_iter().map(String::from).collect(),
            issuer: None,
            typ: None,
            enforce: true,
        };
        assert!(SignedTokenAccess::new(config(vec![])).is_err());
        assert!(SignedTokenAccess::new(config(vec!["not a key"])).is_err());
        assert!(SignedTokenAccess::new(config(vec!["AAAA"])).is_err());
    }

    /// A real relay and real clients: the token is checked against the endpoint id the handshake
    /// proved, and observing admits everyone while counting them.
    #[tokio::test]
    async fn a_relay_admits_by_token() -> n0_error::Result<()> {
        use std::net::Ipv4Addr;

        use iroh_base::RelayUrl;
        use iroh_dns::dns::DnsResolver;
        use iroh_relay::{
            client::ClientBuilder,
            server::{RelayConfig, Server, ServerConfig},
            tls::{CaTlsConfig, default_provider},
        };

        let issuer = SecretKey::from_bytes(&[1; 32]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let client_config = CaTlsConfig::default()
            .client_config(default_provider())
            .unwrap();
        let spawn = |enforce: bool| {
            let mut relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
            relay.access = Arc::new(access(&issuer, enforce));
            let mut config = ServerConfig::default();
            config.relay = Some(relay);
            Server::spawn(config)
        };
        let connect = |url: RelayUrl, key: SecretKey, token: Option<String>| {
            let mut builder = ClientBuilder::new(url, key, DnsResolver::new())
                .tls_client_config(client_config.clone());
            if let Some(token) = token {
                builder = builder.auth_token(token);
            }
            async move { builder.connect().await }
        };

        let server = spawn(true).await?;
        // (both relays count into the first one's metrics: there is one `METRICS` a process)
        count_into(server.metrics().server.clone());
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let a = SecretKey::from_bytes(&[2; 32]);
        let b = SecretKey::from_bytes(&[3; 32]);
        let for_a = token(&issuer, a.public(), now + 3600);
        assert!(
            connect(url.clone(), a.clone(), None).await.is_err(),
            "no token"
        );
        assert!(
            connect(url.clone(), b.clone(), Some(for_a.clone()))
                .await
                .is_err(),
            "another endpoint's token"
        );
        assert!(
            connect(
                url.clone(),
                a.clone(),
                Some(token(&issuer, a.public(), now - 3600))
            )
            .await
            .is_err(),
            "expired"
        );
        let _a = connect(url.clone(), a.clone(), Some(for_a.clone())).await?;

        let observing = spawn(false).await?;
        let url: RelayUrl = format!("http://{}", observing.http_addr().unwrap()).parse()?;
        let _b = connect(url.clone(), b, None).await?;
        let _a = connect(url, a, Some(for_a)).await?;

        let m = &server.metrics().server;
        assert_eq!(
            [
                m.access_token_valid.get(),
                m.access_token_missing.get(),
                m.access_token_invalid.get(),
                m.access_token_denied.get(),
            ],
            [2, 2, 2, 3],
            "valid, missing, invalid, denied"
        );
        Ok(())
    }
}
