//! Complete a server chain that lacks an intermediate, as Chrome does with
//! AIA caIssuers, inside the one handshake.

use rama_boring::{
    error::ErrorStack,
    ex_data::Index,
    ssl::{BoxCustomVerifyFinish, BoxCustomVerifyFuture, Ssl, SslAlert, SslRef, SslVerifyMode},
    stack::Stack,
    x509::{X509, X509StoreContext, X509VerifyError},
};
use rama_boring_sys as ffi;
use rama_core::{extensions::Extension, telemetry::tracing};
use rama_crypto::pki_types::CertificateDer;
use rama_net::address::Host;
use rama_tls::client::{TlsServerCertPinCheck, TlsServerCertPins};
use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, LazyLock},
};

/// Future returned by a [`TlsServerIssuerFetcher`].
pub type IssuerFetchFuture = Pin<Box<dyn Future<Output = Vec<CertificateDer<'static>>> + Send>>;

/// Request extension that finds the missing issuer of a server certificate.
///
/// It is called with the certificate whose issuer the trust store could not
/// find, and returns candidate intermediates (possibly none). The returned
/// certificates are only used as untrusted chain members; trust still comes
/// from the configured store. Without this extension verification is unchanged.
#[derive(Clone, Extension)]
pub struct TlsServerIssuerFetcher(
    Arc<dyn Fn(CertificateDer<'static>) -> IssuerFetchFuture + Send + Sync>,
);

impl TlsServerIssuerFetcher {
    pub fn new<F>(fetch: F) -> Self
    where
        F: Fn(CertificateDer<'static>) -> IssuerFetchFuture + Send + Sync + 'static,
    {
        Self(Arc::new(fetch))
    }
}

impl fmt::Debug for TlsServerIssuerFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TlsServerIssuerFetcher").finish()
    }
}

/// Replace BoringSSL's chain verification with the same verification plus one
/// issuer fetch when the issuer is missing. Certificate pins are applied to the
/// leaf of a verified chain, as `configure_server_cert_pins` does.
pub(super) fn configure_issuer_fetch(
    ssl: &mut SslRef,
    fetcher: TlsServerIssuerFetcher,
    pins: Option<TlsServerCertPins>,
    server_name: Option<Host>,
) {
    ssl.set_async_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
        let Some(leaf) = ssl.peer_certificate() else {
            return Err(SslAlert::BAD_CERTIFICATE);
        };
        let (missing, error) = match verify_chain(ssl, &leaf, &[]) {
            Ok(()) => {
                check_pins(&leaf, pins.as_ref(), server_name.as_ref())?;
                return Ok(Box::pin(async {
                    Ok(Box::new(|_: &mut SslRef| Ok(())) as BoxCustomVerifyFinish)
                }));
            }
            Err(Unverified::MissingIssuer(missing, error)) => (missing, error),
            Err(Unverified::Other(error)) => return Err(refuse(ssl, error)),
        };
        let fetch = (fetcher.0)(missing);
        let pins = pins.clone();
        let server_name = server_name.clone();
        let future: BoxCustomVerifyFuture = Box::pin(async move {
            let fetched = fetch.await;
            let finish: BoxCustomVerifyFinish = Box::new(move |ssl: &mut SslRef| {
                let extra: Vec<X509> = fetched
                    .iter()
                    .filter_map(|der| X509::from_der(der).ok())
                    .collect();
                if extra.is_empty() {
                    return Err(refuse(ssl, error));
                }
                if verify_chain(ssl, &leaf, &extra).is_err() {
                    tracing::debug!(
                        ?server_name,
                        "boring connector: fetched issuer did not complete the chain"
                    );
                    return Err(refuse(ssl, error));
                }
                check_pins(&leaf, pins.as_ref(), server_name.as_ref())
            });
            Ok(finish)
        });
        Ok(future)
    });
}

enum Unverified {
    MissingIssuer(CertificateDer<'static>, X509VerifyError),
    Other(X509VerifyError),
}

/// Verify as BoringSSL does for a client (`ssl_crypto_x509_session_verify_cert_chain`):
/// the context's store, the peer chain as untrusted certificates, the
/// `ssl_server` purpose and the connection's verify parameters.
fn verify_chain(ssl: &mut SslRef, leaf: &X509, extra: &[X509]) -> Result<(), Unverified> {
    let internal = Unverified::Other(X509VerifyError::APPLICATION_VERIFICATION);
    let context = ssl.ssl_context().to_owned();
    let mut untrusted = Stack::new().map_err(|error| internal_error(&error))?;
    for cert in ssl
        .peer_cert_chain()
        .into_iter()
        .flatten()
        .chain(extra.iter().map(|c| &**c))
    {
        untrusted
            .push(cert.to_owned())
            .map_err(|error| internal_error(&error))?;
    }
    let param = ssl.param_mut();
    let mut store_ctx = X509StoreContext::new().map_err(|error| internal_error(&error))?;
    let outcome = store_ctx.init(context.cert_store(), leaf, &untrusted, |ctx| {
        // SAFETY: a foreign-types reference is the native pointer; ctx is
        // initialised and the purpose name is a static C string.
        let set = unsafe {
            ffi::X509_STORE_CTX_set_default(
                std::ptr::from_mut(ctx).cast::<ffi::X509_STORE_CTX>(),
                c"ssl_server".as_ptr(),
            )
        };
        if set != 1 {
            return Ok(Err(None));
        }
        if ctx.verify_param_mut().copy_from(param).is_err() {
            return Ok(Err(None));
        }
        if ctx.verify_cert()? {
            return Ok(Ok(()));
        }
        let error = ctx
            .verify_result()
            .err()
            .unwrap_or(X509VerifyError::APPLICATION_VERIFICATION);
        let missing = matches!(
            error,
            X509VerifyError::UNABLE_TO_GET_ISSUER_CERT
                | X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        )
        .then(|| ctx.current_cert().and_then(|cert| cert.to_der().ok()))
        .flatten();
        Ok(Err(Some((error, missing))))
    });
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(Some((error, Some(der))))) => {
            Err(Unverified::MissingIssuer(CertificateDer::from(der), error))
        }
        Ok(Err(Some((error, None)))) => Err(Unverified::Other(error)),
        Ok(Err(None)) | Err(_) => Err(internal),
    }
}

fn internal_error(error: &ErrorStack) -> Unverified {
    tracing::debug!(%error, "boring connector: issuer re-verification could not run");
    Unverified::Other(X509VerifyError::APPLICATION_VERIFICATION)
}

fn check_pins(
    leaf: &X509,
    pins: Option<&TlsServerCertPins>,
    server_name: Option<&Host>,
) -> Result<(), SslAlert> {
    let Some(pins) = pins else {
        return Ok(());
    };
    let der = leaf.to_der().map_err(|error| {
        tracing::debug!(%error, "boring connector: leaf could not be encoded for pins");
        SslAlert::BAD_CERTIFICATE
    })?;
    match pins.check(server_name, &CertificateDer::from(der)) {
        TlsServerCertPinCheck::Matched | TlsServerCertPinCheck::NotApplicable => Ok(()),
        TlsServerCertPinCheck::Mismatched => {
            tracing::debug!(
                ?server_name,
                "boring connector: server certificate pin mismatch"
            );
            Err(SslAlert::BAD_CERTIFICATE)
        }
    }
}

static CHAIN_ERROR_INDEX: LazyLock<Result<Index<Ssl, X509VerifyError>, ErrorStack>> =
    LazyLock::new(Ssl::new_ex_index::<X509VerifyError>);

/// The chain error the callback refused with. BoringSSL records every refusal
/// of a custom verify callback as `APPLICATION_VERIFICATION`, so handshake
/// evidence reads the real error from here.
pub(super) fn refused_chain_error(ssl: &SslRef) -> Option<X509VerifyError> {
    let index = CHAIN_ERROR_INDEX.as_ref().ok()?;
    ssl.ex_data(*index).copied()
}

fn refuse(ssl: &mut SslRef, error: X509VerifyError) -> SslAlert {
    if let Ok(index) = CHAIN_ERROR_INDEX.as_ref() {
        ssl.set_ex_data(*index, error);
    }
    alert_for(error)
}

/// The alert BoringSSL sends for a failed chain (`ssl_verify_alarm_type`).
fn alert_for(error: X509VerifyError) -> SslAlert {
    use X509VerifyError as E;
    match error {
        E::UNABLE_TO_GET_ISSUER_CERT
        | E::UNABLE_TO_GET_ISSUER_CERT_LOCALLY
        | E::SELF_SIGNED_CERT_IN_CHAIN
        | E::DEPTH_ZERO_SELF_SIGNED_CERT
        | E::UNABLE_TO_VERIFY_LEAF_SIGNATURE
        | E::CERT_UNTRUSTED
        | E::INVALID_CA => SslAlert::UNKNOWN_CA,
        E::CERT_HAS_EXPIRED | E::CERT_NOT_YET_VALID => SslAlert::CERTIFICATE_EXPIRED,
        _ => SslAlert::BAD_CERTIFICATE,
    }
}
