//! Read-only evidence from a failed handshake, never a verification policy.
use std::{error::Error, fmt};

use rama_boring::{
    hash::MessageDigest,
    ssl::SslRef,
    x509::{X509NameRef, X509Ref, X509VerifyError},
};
use rama_boring_tokio::SslErrorStack;
use rama_core::error::{BoxError, BoxErrorExt as _};

/// Bounded public certificate metadata. No DER, key material, SANs or extensions.
#[derive(Debug)]
pub struct PeerCertificateMetadata {
    pub sha256: Option<String>,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
}

/// Evidence read after a handshake failed. The original error remains the source.
#[derive(Debug)]
pub struct TlsHandshakeFailure {
    pub phase: &'static str,
    pub expected_host: String,
    pub verify_code: Option<i32>,
    pub verify_text: Option<String>,
    pub leaf: Option<PeerCertificateMetadata>,
    pub chain: Vec<PeerCertificateMetadata>,
    pub chain_truncated: bool,
    cause: BoxError,
}

impl TlsHandshakeFailure {
    pub(crate) fn observe(ssl: Option<&SslRef>, phase: &'static str, host: &str) -> Self {
        let verify = ssl.map(|ssl| match ssl.verify_result() {
            Err(error) if error == X509VerifyError::APPLICATION_VERIFICATION => {
                Err(super::issuer_fetch::refused_chain_error(ssl).unwrap_or(error))
            }
            result => result,
        });
        let peer = ssl.and_then(SslRef::peer_certificate);
        let chain = ssl.and_then(SslRef::peer_cert_chain);
        Self {
            phase,
            expected_host: bounded(host),
            verify_code: verify
                .as_ref()
                .map(|result| result.as_ref().err().map_or(0, |error| error.as_raw())),
            verify_text: verify.map(|result| {
                result
                    .err()
                    .map_or_else(|| "ok".to_owned(), |error| bounded(error.error_string()))
            }),
            leaf: peer.as_ref().map(|cert| certificate(cert)),
            chain: chain
                .map(|chain| chain.iter().take(6).map(certificate).collect())
                .unwrap_or_default(),
            chain_truncated: chain.is_some_and(|chain| chain.len() > 6),
            cause: BoxError::from_static_str("TLS handshake failed"),
        }
    }

    pub(super) fn with_cause(mut self, cause: BoxError) -> BoxError {
        self.cause = cause;
        Box::new(self)
    }
}

impl fmt::Display for TlsHandshakeFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Keep the native reason visible before downstream sentence caps. Read
        // the retained native error, not Display text or the verification result:
        // an interrupted handshake can have an invalid verification context.
        let cause: &(dyn Error + 'static) = self.cause.as_ref();
        let certificate_failure = std::iter::successors(Some(cause), |&cause| cause.source())
            .filter_map(|cause| cause.downcast_ref::<SslErrorStack>())
            .any(|stack| {
                stack
                    .iter()
                    .any(|error| error.reason() == Some("CERTIFICATE_VERIFY_FAILED"))
            });
        write!(
            f,
            "{} TLS handshake failed ({}verify_error={:?}, peer={}): {}",
            self.phase,
            if certificate_failure {
                "CERTIFICATE_VERIFY_FAILED; "
            } else {
                ""
            },
            self.verify_text,
            if self.leaf.is_some() {
                "present"
            } else {
                "no peer certificate"
            },
            self.cause
        )
    }
}
impl Error for TlsHandshakeFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

fn certificate(cert: &X509Ref) -> PeerCertificateMetadata {
    PeerCertificateMetadata {
        sha256: cert.digest(MessageDigest::sha256()).ok().map(|digest| {
            use std::fmt::Write;
            digest
                .iter()
                .fold(String::with_capacity(64), |mut text, byte| {
                    write!(text, "{byte:02x}").unwrap_or_default();
                    text
                })
        }),
        subject: name(cert.subject_name()),
        issuer: name(cert.issuer_name()),
        not_before: bounded(&cert.not_before().to_string()),
        not_after: bounded(&cert.not_after().to_string()),
    }
}

fn name(name: &X509NameRef) -> String {
    // Bound the bytes before escaping, and the final string too. Debug handles
    // non-UTF8 ASN.1 data without executing or interpreting the name.
    let mut result = String::new();
    for entry in name.entries().take(16) {
        if result.len() >= 256 {
            break;
        }
        result.push_str(entry.object().nid().short_name().unwrap_or("OID"));
        result.push('=');
        for byte in entry.data().as_slice().iter().take(128) {
            result.extend(std::ascii::escape_default(*byte).map(char::from));
            if result.len() >= 256 {
                break;
            }
        }
        result.push(';');
    }
    result.truncate(result.len().min(256));
    result
}

fn bounded(value: &str) -> String {
    let mut result = String::new();
    for byte in value.bytes().take(256) {
        result.extend(std::ascii::escape_default(byte).map(char::from));
        if result.len() >= 256 {
            break;
        }
    }
    result.truncate(result.len().min(256));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_peer_and_unavailable_verify_result_are_explicit() {
        let failure = TlsHandshakeFailure::observe(None, "proxy", "proxy.test");
        assert!(failure.leaf.is_none());
        assert!(failure.chain.is_empty());
        assert!(failure.verify_code.is_none());
        assert!(failure.to_string().contains("no peer certificate"));
    }

    #[test]
    fn certificate_names_escape_controls_and_cap_many_entries() {
        use rama_boring::{nid::Nid, x509::X509NameBuilder};
        let mut builder = X509NameBuilder::new().unwrap();
        builder
            .append_entry_by_nid(Nid::ORGANIZATIONNAME, "line\nbreak")
            .unwrap();
        let single = name(&builder.build());
        assert!(single.contains("line\\nbreak"));
        assert!(!single.contains('\n'));
        let mut builder = X509NameBuilder::new().unwrap();
        for _ in 0..32 {
            builder
                .append_entry_by_nid(Nid::ORGANIZATIONNAME, &"x".repeat(64))
                .unwrap();
        }
        assert!(name(&builder.build()).len() <= 256);
    }

    #[test]
    fn names_are_escaped_and_bounded() {
        assert_eq!(bounded("a\n\0\"\\"), "a\\n\\x00\\\"\\\\");
        assert!(bounded(&"é\n".repeat(1024)).len() <= 256);
        assert!(bounded(&"a\n".repeat(1024)).is_ascii());
    }
}
