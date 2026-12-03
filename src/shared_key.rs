//! Shared Key: what a Blob request carries to prove who sent it.
//!
//! The string to sign Azure documents for version 2009-09-19 and later:
//! the verb, eleven standard headers in a fixed order, every `x-ms-` header
//! canonicalized, and the resource with its query parameters one per line.
//! The signature is HMAC-SHA256 under the account key, base64 both ways.
//! Both sides are here — a Location signs, azure-blob's session verifies —
//! because verifying is the same computation with the HMAC's own
//! constant-time check at the end. azure-blob carried this file until the
//! owner's ruling of 2026-09-22 put what Azure speaks in the Azure crate
//! (ADR-0044).
//!
//! **The body is not signed.** Shared Key covers `Content-Length` and, when
//! the sender chooses to send it, `Content-MD5`; the bytes themselves are
//! covered only through that digest. This is Azure's scheme, not a
//! shortcut here — S3's Signature Version 4 hashes the payload and this
//! does not — and it is why a request that reaches the service over
//! plaintext HTTP can have its content altered by anything in the path.
//! The `tls` feature is the answer to that, not a stronger signature.

use std::fmt::Write as _;

use codec::base64;
use codec::digest::HmacSha256;
use transport::error::{Result, protocol_error};
use xcore::{Clock, SystemClock};

use net::http::Request;
use net::http::date::rfc1123;

/// The service version every request names.
pub const VERSION: &str = "2021-08-06";

/// The standard headers in the order the string to sign lists them.
const STANDARD_HEADERS: [&str; 11] = [
    "content-encoding",
    "content-language",
    "content-length",
    "content-md5",
    "content-type",
    "date",
    "if-modified-since",
    "if-match",
    "if-none-match",
    "if-unmodified-since",
    "range",
];

/// The account and key a signature is made under.
#[derive(Clone, Debug)]
pub struct Signer {
    account: String,
    key: Vec<u8>,
}

impl Signer {
    /// Sign as `account` with its key, as the portal shows it: base64.
    ///
    /// # Errors
    /// Where `key_base64` is not base64.
    pub fn new(account: &str, key_base64: &str) -> Result<Self> {
        let key = base64::decode(key_base64.trim())
            .map_err(|e| protocol_error(format!("an account key that is not base64: {e}")))?;
        Ok(Self {
            account: account.to_string(),
            key,
        })
    }

    /// Sign `request` as of `at`, an RFC 1123 moment such as [`now`] gives,
    /// adding `x-ms-date`, `x-ms-version` and `Authorization`.
    #[must_use]
    pub fn sign(&self, request: Request, at: &str) -> Request {
        let length = request.body.len() as u64;
        self.sign_sized(request, length, at)
    }

    /// Sign `request`'s head as [`Signer::sign`] signs a request, its body
    /// `length` bytes written after it as they are read: Shared Key signs
    /// the length, never the bytes, so a Message is signed before its first
    /// byte is read (open problem 38, 2026-12-02).
    #[must_use]
    pub fn sign_sized(&self, request: Request, length: u64, at: &str) -> Request {
        let request = request
            .header("x-ms-date", at)
            .header("x-ms-version", VERSION);
        let signature = self.signature(&string_to_sign(&self.account, &request, length));
        request.header(
            "Authorization",
            &format!("SharedKey {}:{signature}", self.account),
        )
    }

    /// Whether `request` carries the signature this signer would have made.
    ///
    /// # Errors
    /// Where the request has no `Authorization`, or one that differs.
    pub fn verify(&self, request: &Request) -> Result<()> {
        let authorization = request
            .header_value("authorization")
            .ok_or_else(|| protocol_error("a request with no Authorization"))?;
        let differs = || protocol_error("a signature that does not match");
        let signature = authorization
            .strip_prefix("SharedKey ")
            .and_then(|rest| rest.split_once(':'))
            .filter(|(account, _)| *account == self.account)
            .map(|(_, signature)| signature)
            .ok_or_else(differs)?;
        let given = base64::decode(signature).map_err(|_| differs())?;
        let length = request.body.len() as u64;
        if self
            .mac(&string_to_sign(&self.account, request, length))
            .verify(&given)
        {
            return Ok(());
        }
        Err(differs())
    }

    fn signature(&self, to_sign: &str) -> String {
        base64::encode(&self.mac(to_sign).finish())
    }

    /// The HMAC under the account key: finished it is the signature, and
    /// its check compares one in constant time.
    fn mac(&self, to_sign: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new(&self.key);
        mac.update(to_sign.as_bytes());
        mac
    }
}

/// The string to sign: the verb, the standard headers, the canonicalized
/// `x-ms-` headers and the canonicalized resource, newline-separated.
///
/// `Content-Length` is the body's length, `length`, and empty where the
/// body is empty, as versions from 2015-02-21 have it.
#[must_use]
fn string_to_sign(account: &str, request: &Request, length: u64) -> String {
    let mut lines = vec![request.method.clone()];
    for name in STANDARD_HEADERS {
        lines.push(if name == "content-length" {
            if length == 0 {
                String::new()
            } else {
                length.to_string()
            }
        } else {
            request.header_value(name).unwrap_or("").to_string()
        });
    }
    let mut canonical: Vec<(String, String)> = request
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
        .filter(|(name, _)| name.starts_with("x-ms-"))
        .collect();
    canonical.sort();
    for (name, value) in canonical {
        lines.push(format!("{name}:{value}"));
    }
    let mut query: Vec<(String, &str)> = request
        .query
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.as_str()))
        .collect();
    query.sort();
    let mut resource = format!("/{account}{}", request.path);
    for (name, value) in query {
        write!(resource, "\n{name}:{value}").expect("writing to a String cannot fail");
    }
    lines.push(resource);
    lines.join("\n")
}

/// The moment now, as `x-ms-date` writes it: `Tue, 08 Sep 2026 12:00:00 GMT`
/// — RFC 1123, which is HTTP's to write (`net::http::date`, ADR-0044), the
/// seconds read off the one clock (`xcore::Clock`).
#[must_use]
pub fn now() -> String {
    rfc1123(SystemClock.unix_seconds())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "c2VjcmV0";
    const AT: &str = "Tue, 08 Sep 2026 12:00:00 GMT";

    #[test]
    fn the_string_to_sign_is_laid_out_as_azure_documents_it() {
        let request = Request::new("GET", "/orders")
            .query("restype", "container")
            .query("comp", "list")
            .query("prefix", "in/")
            .header("Host", "blob.local")
            .header("x-ms-version", VERSION)
            .header("x-ms-date", AT);
        assert_eq!(
            string_to_sign("acct", &request, 0),
            format!(
                "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:{AT}\nx-ms-version:{VERSION}\n\
                 /acct/orders\ncomp:list\nprefix:in/\nrestype:container"
            )
        );
        let put = Request::new("PUT", "/orders/in%2F1.edi")
            .header("Content-Type", "application/octet-stream")
            .header("x-ms-blob-type", "BlockBlob")
            .body(b"UNA");
        let to_sign = string_to_sign("acct", &put, 3);
        let lines: Vec<&str> = to_sign.split('\n').collect();
        assert_eq!(lines[3], "3", "content-length is the body's length");
        assert_eq!(lines[5], "application/octet-stream");
        assert_eq!(lines[12], "x-ms-blob-type:BlockBlob");
        assert_eq!(lines[13], "/acct/orders/in%2F1.edi");
    }

    #[test]
    fn a_signature_verifies_and_a_tampered_request_or_another_key_does_not() {
        let signer = Signer::new("acct", KEY).expect("base64");
        let sent = signer.sign(
            Request::new("PUT", "/orders/in/1.edi")
                .header("Host", "blob.local")
                .body(b"UNA"),
            &now(),
        );
        assert!(sent.header_value("x-ms-version").is_some());
        assert!(
            sent.header_value("authorization")
                .expect("signed")
                .starts_with("SharedKey acct:")
        );
        signer.verify(&sent).expect("verifies");
        let mut tampered = sent.clone();
        tampered.body = b"UNB".to_vec();
        signer.verify(&tampered).expect(
            "Shared Key signs Content-Length, not the bytes: a same-length \
             body still verifies, which is the scheme, not a defect here",
        );
        let mut tampered = sent.clone();
        tampered.body = b"UNA and more".to_vec();
        assert!(signer.verify(&tampered).is_err(), "the length is signed");
        let mut tampered = sent.clone();
        tampered.path = "/orders/in/2.edi".to_string();
        assert!(signer.verify(&tampered).is_err());
        // A head signed for a body written after it as it is read
        // verifies once that body arrives (open problem 38, 2026-12-02).
        let head = Request::new("PUT", "/orders/in/1.edi").header("Host", "blob.local");
        let mut streamed = signer.sign_sized(head, 3, &now());
        streamed.body = b"UNA".to_vec();
        signer.verify(&streamed).expect("verifies with its body");
        let other = Signer::new("acct", "d3Jvbmc=").expect("base64");
        assert!(other.verify(&sent).is_err());
        assert!(signer.verify(&Request::new("GET", "/")).is_err());
        assert!(Signer::new("acct", "not base64!").is_err());
        assert!(now().ends_with(" GMT"));
    }
}
