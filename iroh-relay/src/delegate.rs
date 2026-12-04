//! A relay token handed on by the endpoint it was issued for to another endpoint of the same owner.
//!
//! A relay that admits clients by a token issued for their endpoint id (the relay binary's `access.signed_token`)
//! refuses an endpoint whose id the token does not name. An owner often runs endpoints of other ids beside its own:
//! a short-lived one measuring a relay, one held on a relay to keep a connection there, one per relay for a way
//! through it alone. Rather than ask the issuer for a token for each, the owner hands its own token on: the delegated
//! token is the owner's token, a `~`, and the owner's Ed25519 signature (base64url) over [`message`], which names the
//! endpoint it is handed to and the very token it hands on. The relay checks the owner's token for the owner's id
//! (the token's subject) and the signature by that id's key, so the delegated token is of no use to any endpoint but
//! the one it names, and lasts no longer than the owner's token.

use iroh_base::{EndpointId, SecretKey, Signature};

/// What separates the owner's token from the owner's signature.
pub const SEPARATOR: char = '~';

/// What a delegation is signed under, so a signature made for anything else is never taken for one.
pub const CONTEXT: &str = "stillfail-relay-delegate/1";

/// What the owner signs to hand `token` on to `endpoint`: [`CONTEXT`], `:`, the endpoint id in lowercase hex, `:`,
/// the token as it is sent.
pub fn message(endpoint: EndpointId, token: &str) -> Vec<u8> {
    format!(
        "{CONTEXT}:{}:{token}",
        data_encoding::HEXLOWER.encode(endpoint.as_bytes())
    )
    .into_bytes()
}

/// `token`, the owner's (issued for `owner.public()`), handed on to `endpoint`.
pub fn delegate(owner: &SecretKey, token: &str, endpoint: EndpointId) -> String {
    let signature = owner.sign(&message(endpoint, token));
    format!(
        "{token}{SEPARATOR}{}",
        data_encoding::BASE64URL_NOPAD.encode(&signature.to_bytes())
    )
}

/// The owner's token and signature of a delegated token, or none for a token that is not one.
pub fn split(token: &str) -> Option<(&str, Signature)> {
    let (owner_token, signature) = token.rsplit_once(SEPARATOR)?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(signature.as_bytes())
        .ok()?;
    let bytes: [u8; Signature::LENGTH] = bytes.try_into().ok()?;
    Some((owner_token, Signature::from_bytes(&bytes)))
}

/// Whether `token` looks like a token issued for one endpoint (a compact JWS: three parts, no delegation), the only
/// kind worth handing on; a shared token, or one already delegated, is not.
pub fn is_issued_token(token: &str) -> bool {
    !token.contains(SEPARATOR) && token.split('.').count() == 3
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delegation_splits_back_and_verifies_for_its_endpoint_alone() {
        let owner = SecretKey::from_bytes(&[1; 32]);
        let aux = SecretKey::from_bytes(&[2; 32]).public();
        let other = SecretKey::from_bytes(&[3; 32]).public();
        let delegated = delegate(&owner, "h.p.s", aux);
        let (token, signature) = split(&delegated).unwrap();
        assert_eq!(token, "h.p.s");
        assert!(
            owner
                .public()
                .verify(&message(aux, token), &signature)
                .is_ok()
        );
        assert!(
            owner
                .public()
                .verify(&message(other, token), &signature)
                .is_err()
        );
        assert!(
            owner
                .public()
                .verify(&message(aux, "h.p.t"), &signature)
                .is_err()
        );
        assert!(split("h.p.s").is_none());
        assert!(split("h.p.s~not-a-signature").is_none());
        assert!(is_issued_token("h.p.s"));
        assert!(!is_issued_token(&delegated));
        assert!(!is_issued_token("shared-secret"));
    }
}
