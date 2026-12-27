//! What the relay and the computers have in common: how they prove who they are, and
//! how they write messages.
//!
//! All connections use TLS 1.3 from rustls. Computers have no certificates. They show
//! the key that they enrolled with, as a raw public key (RFC 7250).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow, ensure};
use proto::sign::{Envelope, PrivateKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig,
    SignatureScheme,
    client::{
        AlwaysResolvesClientRawPublicKeys, Resumption, WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature_with_raw_key},
    pki_types::{
        CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer,
        UnixTime, pem::PemObject,
    },
    server::{
        AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
    sign::CertifiedKey,
    version::TLS13,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
pub use tokio_rustls::TlsConnector;
use tokio_rustls::{TlsAcceptor, client, server};

/// How long each step of making a connection may take.
pub const PATIENCE: Duration = Duration::from_secs(10);
/// A link on which nothing came for this long is dead.
pub const SILENCE: Duration = Duration::from_secs(100);
const MAX_MESSAGE: usize = 16 << 10;

/// The first thing that a computer tells the relay.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Hello {
    /// A gateway waits for callers.
    Wait { pass: Envelope },
    /// A caller wants to reach a gateway.
    Call { pass: Envelope },
    /// A gateway takes the call that it was told about.
    Answer { id: String },
}

/// Empty if all is well, or else what is wrong.
#[derive(Debug, Serialize, Deserialize)]
pub struct Reply {
    pub problem: String,
}

/// What the relay tells a gateway that waits.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum News {
    Call {
        id: String,
    },
    /// Shows that the link still works.
    Nothing,
}

/// What a gateway that waits tells the relay, before its pass runs out.
#[derive(Debug, Serialize, Deserialize)]
pub struct Stay {
    pub pass: Envelope,
}

pub async fn send(stream: &mut (impl AsyncWrite + Unpin), message: &impl Serialize) -> Result<()> {
    let body = serde_json::to_vec(message)?;
    ensure!(body.len() <= MAX_MESSAGE, "a message is too long");
    let mut whole = (body.len() as u32).to_be_bytes().to_vec();
    whole.extend(body);
    stream.write_all(&whole).await?;
    stream.flush().await?;
    Ok(())
}

/// Not safe to give up on halfway: the rest of the message would be left in the stream.
pub async fn receive<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    let length = stream.read_u32().await? as usize;
    ensure!(length <= MAX_MESSAGE, "a message is too long");
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await?;
    serde_json::from_slice(&body).context("a message is not valid")
}

/// The same with a limit on the time.
pub async fn receive_soon<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> Result<T> {
    timeout(PATIENCE, receive(stream))
        .await
        .context("no answer in time")?
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

fn identity(key: &PrivateKey) -> Result<Arc<CertifiedKey>> {
    let secret = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_der()?));
    Ok(Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(key.public().to_der()?)],
        aws_lc_rs::sign::any_supported_type(&secret)?,
    )))
}

/// Takes any computer that proves to have the key that it shows. Which computer that is,
/// and what it may do, must be checked afterwards: see [`caller_key`].
#[derive(Debug)]
struct AnyKey(Arc<CryptoProvider>);

/// Takes only the one computer that has this key.
#[derive(Debug)]
struct OneKey(Arc<CryptoProvider>, Vec<u8>);

fn check_signature(
    provider: &CryptoProvider,
    message: &[u8],
    key: &CertificateDer<'_>,
    signed: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, rustls::Error> {
    verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(key.as_ref()),
        signed,
        &provider.signature_verification_algorithms,
    )
}

fn no_tls12() -> Result<HandshakeSignatureValid, rustls::Error> {
    Err(rustls::Error::General("only TLS 1.3 is used here".into()))
}

impl ClientCertVerifier for AnyKey {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _key: &CertificateDer<'_>,
        _rest: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _key: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature(&self.0, message, key, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ServerCertVerifier for OneKey {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        _rest: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if key.as_ref() != self.1 {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _key: &CertificateDer<'_>,
        _signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        no_tls12()
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        check_signature(&self.0, message, key, signed)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn client(verifier: Arc<dyn ServerCertVerifier>, key: &PrivateKey) -> Result<TlsConnector> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(identity(
            key,
        )?)));
    // Every connection proves both keys again.
    config.resumption = Resumption::disabled();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn without_memory(mut config: ServerConfig) -> TlsAcceptor {
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    TlsAcceptor::from(Arc::new(config))
}

/// Trusts only the certificate authorities in this PEM text.
pub fn trust_only(pem: &[u8]) -> Result<Arc<dyn ServerCertVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(pem) {
        roots.add(certificate.map_err(|error| anyhow!("read a CA certificate: {error}"))?)?;
    }
    Ok(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider()).build()?)
}

/// For a computer that dials a relay. The relay has an ordinary certificate, which
/// `verifier` judges.
pub fn to_relay(verifier: Arc<dyn ServerCertVerifier>, key: &PrivateKey) -> Result<TlsConnector> {
    client(verifier, key)
}

/// For a caller that talks to a gateway, through the relay.
pub fn to_gateway(gateway_key: Vec<u8>, key: &PrivateKey) -> Result<TlsConnector> {
    client(Arc::new(OneKey(provider(), gateway_key)), key)
}

/// For a gateway that takes a call.
pub fn as_gateway(key: &PrivateKey) -> Result<TlsAcceptor> {
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(AnyKey(provider())))
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(identity(
            key,
        )?)));
    Ok(without_memory(config))
}

/// For the relay itself, with its certificate and key as PEM.
pub fn as_relay(certificates: &[u8], key: &[u8]) -> Result<TlsAcceptor> {
    let certificates = CertificateDer::pem_slice_iter(certificates)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow!("read the certificate: {error}"))?;
    let key = PrivateKeyDer::from_pem_slice(key)
        .map_err(|error| anyhow!("read the certificate's key: {error}"))?;
    let config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&TLS13])?
        .with_client_cert_verifier(Arc::new(AnyKey(provider())))
        .with_single_cert(certificates, key)?;
    Ok(without_memory(config))
}

/// The key that the other end has proven to have.
pub fn caller_key<S>(stream: &server::TlsStream<S>) -> Result<Vec<u8>> {
    let (_, connection) = stream.get_ref();
    let shown = connection.peer_certificates().and_then(<[_]>::first);
    Ok(shown.context("the other end showed no key")?.to_vec())
}

/// Finds out when the other end is gone without a word, and sends small pieces at once.
pub fn tune(stream: &TcpStream) -> Result<()> {
    let probes = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(15));
    socket2::SockRef::from(stream).set_tcp_keepalive(&probes)?;
    stream.set_nodelay(true)?;
    Ok(())
}

pub type ToRelay = client::TlsStream<TcpStream>;

/// Dials a relay and says what for.
pub async fn dial(relay: &str, tls: &TlsConnector, hello: &Hello) -> Result<ToRelay> {
    let work = async {
        let stream = TcpStream::connect(relay).await?;
        tune(&stream)?;
        let host = relay.rsplit_once(':').map_or(relay, |(host, _)| host);
        let name = ServerName::try_from(host.to_owned())?;
        let mut stream = tls.connect(name, stream).await?;
        send(&mut stream, hello).await?;
        anyhow::Ok(stream)
    };
    let mut stream = timeout(PATIENCE, work)
        .await
        .context("no answer in time")
        .flatten()
        .with_context(|| format!("reach the relay {relay}"))?;
    // The relay may have to wait for the gateway first.
    let reply: Reply = timeout(PATIENCE * 2, receive(&mut stream))
        .await
        .context("the relay did not answer in time")??;
    ensure!(reply.problem.is_empty(), "the relay: {}", reply.problem);
    Ok(stream)
}

/// Dials something inside the network.
pub async fn reach(address: SocketAddr) -> Result<TcpStream> {
    let stream = timeout(PATIENCE, TcpStream::connect(address))
        .await
        .context("no answer in time")??;
    tune(&stream)?;
    Ok(stream)
}
