//! What an Azure technology carries for Shared Key and the Shared Access
//! Signature, which signs and checks nothing here: each mechanism is its
//! module's, xmip-core-authenticate-azure-shared-key and
//! xmip-core-authenticate-azure-sas, reached through the presenting and
//! admitting traits (`http::signed`; ADR-0068, amendment 2026-12-04; the
//! owner, 2026-12-04: *Each authentication should be in its module aka
//! repo*).
//!
//! A Shared Key request carries `x-ms-date` and `x-ms-version`, which the
//! technology writes before it is signed ([`dated`]), and is signed under
//! no scope. A Shared Access Signature is made for the resource a request
//! is for, its scope: the hub's or the queue's URL. A far end hands a
//! request it took to its admission ([`admitted`]), the scope unread, since
//! a token names its own resource.
//!
//! Until 2026-12-04 the signers and their checks were here, `shared_key`
//! and `sas`.

use net::http::Request;
use net::http::date::rfc1123;
use transport::admit::Admit;
use transport::error::Result;
use transport::{Channel, Form, Frame};
use xcore::{Clock, SystemClock};

/// The form a Blob account's key goes out in: Shared Key, signing each
/// request (azure-blob's `Configured::OWN`).
pub const SHARED_KEY: &[Form] = &[Form::new(Frame::Authorization, "SharedKey")];

/// The form a shared access policy's key goes out in: a Shared Access
/// Signature made for each request (azure-service-bus' and
/// azure-event-hubs' `Configured::OWN`).
pub const SAS: &[Form] = &[Form::new(Frame::Authorization, "SharedAccessSignature")];

/// Where an Azure technology presents an identity: in `Authorization`
/// (`Configured::FRAMES`).
pub const FRAMES: &[Frame] = &[Frame::Authorization];

/// The service version a Shared Key request names, in `x-ms-version`.
pub const VERSION: &str = "2021-08-06";

/// `request` dated now in `x-ms-date` and naming [`VERSION`]: what a Shared
/// Key request carries before it is signed.
#[must_use]
pub fn dated(request: Request) -> Request {
    request
        .header("x-ms-date", &now())
        .header("x-ms-version", VERSION)
}

/// The moment now, as `x-ms-date` writes it: `Tue, 08 Sep 2026 12:00:00
/// GMT` — RFC 1123, which is HTTP's to write (`net::http::date`), the
/// seconds read off the one clock (`xcore::Clock`).
#[must_use]
pub fn now() -> String {
    rfc1123(SystemClock.unix_seconds())
}

/// The name `admit` admits `request` as — an account, a policy — by the
/// mechanism its `Authorization` names: what an Azure far end serves a
/// request on.
///
/// # Errors
///
/// In the words the mechanism or the gates refused it in, a Service Bus
/// refusal's subcode first (`http::signed::admitted`).
pub fn admitted(admit: &dyn Admit, request: &Request) -> Result<String> {
    http::signed::admitted(admit, "", request, Channel::clear())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_key_request_is_dated_and_names_its_version() {
        let dated = dated(Request::new("GET", "/probe"));
        let date = dated.header_value("x-ms-date").expect("dated");
        assert!(date.ends_with(" GMT"), "{date}");
        assert_eq!(dated.header_value("x-ms-version"), Some(VERSION));
        assert_eq!(SHARED_KEY[0].name, "SharedKey");
        assert_eq!(SAS[0].name, "SharedAccessSignature");
    }
}
