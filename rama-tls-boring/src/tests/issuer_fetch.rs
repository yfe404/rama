//! A server that sends only its leaf: the issuer fetcher completes the chain
//! inside the one handshake, and nothing else changes without it.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use rama_boring::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
    },
};
use rama_core::{Layer, Service as _, ServiceInput, error::BoxError, service::service_fn};
use rama_crypto::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rama_net::address::Host;
use rama_tls::{
    client::TlsClientConfig,
    server::{ServerAuthData, TlsServerConfig},
};

use crate::{
    client::{
        TlsConnectError, TlsConnectorData, TlsHandshakeFailure, TlsServerIssuerFetcher, tls_connect,
    },
    server::TlsAcceptorLayer,
};

const HOST: &str = "leaf-only.example";

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn cert(
    common_name: &str,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    ca: bool,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(common_name.len() as u32 + 1).unwrap();
    builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    match issuer {
        Some((issuer, _)) => builder.set_issuer_name(issuer.subject_name()).unwrap(),
        None => builder.set_issuer_name(&name).unwrap(),
    }
    builder.set_pubkey(key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if ca {
        let constraints = BasicConstraints::new().critical().ca().build().unwrap();
        builder.append_extension(&constraints).unwrap();
        let usage = KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap();
        builder.append_extension(&usage).unwrap();
    } else {
        let san = SubjectAlternativeName::new()
            .dns(HOST)
            .build(&builder.x509v3_context(issuer.map(|(cert, _)| &**cert), None))
            .unwrap();
        builder.append_extension(&san).unwrap();
    }
    let signer = issuer.map_or(key, |(_, key)| key);
    builder.sign(signer, MessageDigest::sha256()).unwrap();
    builder.build()
}

struct Pki {
    root: CertificateDer<'static>,
    intermediate: CertificateDer<'static>,
    leaf: CertificateDer<'static>,
    leaf_key: PKey<Private>,
}

fn pki() -> Pki {
    let root_key = key();
    let root = cert("Leaf-only Root", &root_key, None, true);
    let intermediate_key = key();
    let intermediate = cert(
        "Leaf-only Intermediate",
        &intermediate_key,
        Some((&root, &root_key)),
        true,
    );
    let leaf_key = key();
    let leaf = cert(
        HOST,
        &leaf_key,
        Some((&intermediate, &intermediate_key)),
        false,
    );
    Pki {
        root: root.to_der().unwrap().into(),
        intermediate: intermediate.to_der().unwrap().into(),
        leaf: leaf.to_der().unwrap().into(),
        leaf_key,
    }
}

/// X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY, the error of a leaf-only chain.
const MISSING_ISSUER: Option<i32> = Some(20);

/// Connect to a server sending only `pki.leaf`, trusting only `pki.root`.
/// `Ok` on success, else the X509 error the handshake evidence reports.
async fn connect(pki: &Pki, fetcher: Option<TlsServerIssuerFetcher>) -> Result<(), Option<i32>> {
    connect_serving(pki, vec![pki.leaf.clone()], fetcher).await
}

async fn connect_serving(
    pki: &Pki,
    cert_chain: Vec<CertificateDer<'static>>,
    fetcher: Option<TlsServerIssuerFetcher>,
) -> Result<(), Option<i32>> {
    let private_key = PrivatePkcs8KeyDer::from(pki.leaf_key.private_key_to_der_pkcs8().unwrap());
    let server = TlsAcceptorLayer::new(TlsServerConfig::new().with_single_cert(ServerAuthData {
        cert_chain,
        private_key: private_key.into(),
        ocsp: None,
    }))
    .into_layer(service_fn(async |_stream| Ok::<_, BoxError>(())));

    let mut client = TlsConnectorData::try_from(
        &TlsClientConfig::new()
            .with_server_name(Host::from_static(HOST))
            .try_with_server_trust_anchors([pki.root.clone()])
            .unwrap(),
    )
    .unwrap();
    client.issuer_fetcher = fetcher;

    let (stream_client, stream_server) = tokio::io::duplex(usize::MAX);
    let (_, client_result) = tokio::join!(
        server.serve(ServiceInput::new(stream_server)),
        tls_connect(ServiceInput::new(stream_client), Some(client)),
    );
    match client_result {
        Ok(_) => Ok(()),
        Err(TlsConnectError::Handshake { error, .. }) => {
            Err(TlsHandshakeFailure::observe(error.ssl(), "destination", HOST).verify_code)
        }
        Err(TlsConnectError::Builder(_)) => Err(None),
    }
}

/// A fetcher answering `certs`, counting calls and keeping the asked certificate.
fn fetcher(
    certs: Vec<CertificateDer<'static>>,
) -> (
    TlsServerIssuerFetcher,
    Arc<AtomicUsize>,
    Arc<parking_lot::Mutex<Vec<CertificateDer<'static>>>>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let asked = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let fetcher = TlsServerIssuerFetcher::new({
        let calls = calls.clone();
        let asked = asked.clone();
        move |cert| {
            calls.fetch_add(1, Ordering::SeqCst);
            asked.lock().push(cert);
            let certs = certs.clone();
            Box::pin(async move { certs })
        }
    });
    (fetcher, calls, asked)
}

#[tokio::test]
async fn leaf_only_chain_fails_without_a_fetcher() {
    assert_eq!(connect(&pki(), None).await, Err(MISSING_ISSUER));
}

#[tokio::test]
async fn fetched_intermediate_completes_the_chain_in_one_handshake() {
    let pki = pki();
    let (fetcher, calls, asked) = fetcher(vec![pki.intermediate.clone()]);
    assert_eq!(connect(&pki, Some(fetcher)).await, Ok(()));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(asked.lock().as_slice(), std::slice::from_ref(&pki.leaf));
}

#[tokio::test]
async fn empty_or_wrong_fetch_keeps_the_failure() {
    let pki = pki();
    let (empty, calls, _) = fetcher(Vec::new());
    // The refusal reports the chain's own error, not BoringSSL's callback error.
    assert_eq!(connect(&pki, Some(empty)).await, Err(MISSING_ISSUER));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let other = self::pki();
    let (wrong, _, _) = fetcher(vec![
        other.intermediate,
        CertificateDer::from(vec![1, 2, 3]),
    ]);
    assert_eq!(connect(&pki, Some(wrong)).await, Err(MISSING_ISSUER));
}

#[tokio::test]
async fn complete_chain_never_calls_the_fetcher() {
    let pki = pki();
    let (fetcher, calls, _) = fetcher(vec![pki.intermediate.clone()]);
    let chain = vec![pki.leaf.clone(), pki.intermediate.clone()];
    assert_eq!(connect_serving(&pki, chain, Some(fetcher)).await, Ok(()));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}
