// SPDX-FileCopyrightText: 2026 Jonathan Bastien-Filiatrault <joe@x2a.org>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Ed25519 raw public key authentication (RFC 7250) over TLS 1.3 / QUIC.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::pkcs8::{DecodePublicKey as _, EncodePublicKey as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::AlwaysResolvesClientRawPublicKeys;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::AlwaysResolvesServerRawPublicKeys;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{CertifiedKey, Signer as RustlsSigner, SigningKey as RustlsSigningKey};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error as TlsError, PeerMisbehaved,
    SignatureAlgorithm, SignatureScheme,
};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

use crate::wire::ALPN;

/// Raw Ed25519 key length in bytes.
pub const KEY_LEN: usize = 32;

/// Errors related to key parsing, SPKI encoding, or TLS/QUIC configuration.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("OS random number generator failed: {0}")]
    Random(String),

    #[error("invalid base64 key encoding: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("invalid key length: expected {KEY_LEN} bytes, got {0}")]
    KeyLength(usize),

    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),

    #[error("SPKI DER encoding/decoding error: {0}")]
    Spki(String),

    #[error("TLS configuration error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("QUIC TLS configuration error: {0}")]
    QuicCrypto(#[from] quinn::crypto::rustls::NoInitialCipherSuite),

    #[error("missing or invalid authenticated peer identity")]
    MissingPeerIdentity,
}

/// WireGuard-compatible raw 32-byte Ed25519 private key (zeroized on drop).
#[derive(Clone)]
pub struct PrivateKey {
    inner: SigningKey,
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(<redacted>)")
    }
}

impl PrivateKey {
    /// Generate a fresh Ed25519 private key using the OS CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; KEY_LEN];
        getrandom::fill(&mut seed).map_err(|e| CryptoError::Random(e.to_string()))?;
        let inner = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self { inner })
    }

    /// Parse a 44-character standard base64 Ed25519 private key.
    pub fn from_base64(input: &str) -> Result<Self, CryptoError> {
        let mut decoded = Zeroizing::new(BASE64_STANDARD.decode(input.trim())?);
        if decoded.len() != KEY_LEN {
            return Err(CryptoError::KeyLength(decoded.len()));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&decoded);
        decoded.zeroize();
        let inner = SigningKey::from_bytes(&bytes);
        bytes.zeroize();
        Ok(Self { inner })
    }

    /// Encode this private key as standard base64 (44 characters).
    pub fn to_base64(&self) -> Zeroizing<String> {
        let mut bytes = self.inner.to_bytes();
        let encoded = Zeroizing::new(BASE64_STANDARD.encode(bytes));
        bytes.zeroize();
        encoded
    }

    /// Derive the corresponding Ed25519 public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            inner: self.inner.verifying_key(),
        }
    }

    /// Build a `rustls` RFC 7250 `CertifiedKey` containing this key's SPKI DER and signer.
    pub fn to_certified_key(&self) -> Result<Arc<CertifiedKey>, CryptoError> {
        let spki = self.public_key().to_spki_der()?;
        let signer = Arc::new(DalekSigningKey {
            signing_key: self.inner.clone(),
            spki_der: spki.as_ref().to_vec(),
        });
        Ok(Arc::new(CertifiedKey::new(vec![spki], signer)))
    }
}

/// WireGuard-compatible raw 32-byte Ed25519 public key.
#[derive(Copy, Clone, PartialEq, Eq, Hash)]
pub struct PublicKey {
    inner: VerifyingKey,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl PublicKey {
    /// Parse a 44-character standard base64 Ed25519 public key.
    pub fn from_base64(input: &str) -> Result<Self, CryptoError> {
        let decoded = BASE64_STANDARD.decode(input.trim())?;
        if decoded.len() != KEY_LEN {
            return Err(CryptoError::KeyLength(decoded.len()));
        }
        let mut bytes = [0u8; KEY_LEN];
        bytes.copy_from_slice(&decoded);
        let inner = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Encode this public key as standard base64 (44 characters).
    pub fn to_base64(&self) -> String {
        BASE64_STANDARD.encode(self.inner.to_bytes())
    }

    /// Raw 32-byte compressed Ed25519 public key representation.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.inner.as_bytes()
    }

    /// Encode as an ASN.1 `SubjectPublicKeyInfo` DER blob for RFC 7250 TLS exchange.
    pub fn to_spki_der(&self) -> Result<CertificateDer<'static>, CryptoError> {
        let doc = self
            .inner
            .to_public_key_der()
            .map_err(|e| CryptoError::Spki(e.to_string()))?;
        Ok(CertificateDer::from(doc.into_vec()))
    }

    /// Decode from an ASN.1 `SubjectPublicKeyInfo` DER blob received during RFC 7250 TLS.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, CryptoError> {
        let inner =
            VerifyingKey::from_public_key_der(der).map_err(|e| CryptoError::Spki(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Strictly verify an Ed25519 signature over `message`.
    fn verify_strict(&self, message: &[u8], signature: &[u8]) -> Result<(), TlsError> {
        let sig = Signature::from_slice(signature)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))?;
        self.inner
            .verify_strict(message, &sig)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadSignature))
    }
}

/// Thin `rustls::sign::SigningKey` adapter backed by `ed25519-dalek`.
struct DalekSigningKey {
    signing_key: SigningKey,
    spki_der: Vec<u8>,
}

impl fmt::Debug for DalekSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DalekSigningKey(ED25519)")
    }
}

impl RustlsSigningKey for DalekSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn RustlsSigner>> {
        if offered.contains(&SignatureScheme::ED25519) {
            Some(Box::new(DalekSigner(self.signing_key.clone())))
        } else {
            None
        }
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(self.spki_der.as_slice()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct DalekSigner(SigningKey);

impl fmt::Debug for DalekSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DalekSigner(ED25519)")
    }
}

impl RustlsSigner for DalekSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

fn verify_ed25519_tls13(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    let key = PublicKey::from_spki_der(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    key.verify_strict(message, dss.signature())?;
    Ok(HandshakeSignatureValid::assertion())
}

/// Client-side RFC 7250 verifier pinning a single expected server Ed25519 public key.
#[derive(Debug)]
struct PinnedServerKeyVerifier {
    expected: PublicKey,
}

impl PinnedServerKeyVerifier {
    fn new(expected: PublicKey) -> Self {
        Self { expected }
    }
}

impl ServerCertVerifier for PinnedServerKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }
        let presented = PublicKey::from_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if presented != self.expected {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::CertificateVerify,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Server-side RFC 7250 verifier accepting only configured peer Ed25519 public keys.
#[derive(Debug)]
struct AllowedClientsKeyVerifier {
    allowed: HashSet<PublicKey>,
}

impl AllowedClientsKeyVerifier {
    fn new(allowed: impl IntoIterator<Item = PublicKey>) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
        }
    }
}

impl ClientCertVerifier for AllowedClientsKeyVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadEncoding));
        }
        let presented = PublicKey::from_spki_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !self.allowed.contains(&presented) {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InappropriateHandshakeMessage {
            expect_types: vec![],
            got_type: rustls::HandshakeType::CertificateVerify,
        })
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519_tls13(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[allow(deprecated)] // Intentional: ring provides a compact, cmake-free ARMv8/CM4 TLS backend.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a mutual-auth RFC 7250 `rustls::ServerConfig` for QUIC (`canwire/1`).
pub fn build_server_tls_config(
    private_key: &PrivateKey,
    allowed_peers: &[PublicKey],
) -> Result<rustls::ServerConfig, CryptoError> {
    let provider = crypto_provider();
    let certified_key = private_key.to_certified_key()?;
    let client_verifier = Arc::new(AllowedClientsKeyVerifier::new(
        allowed_peers.iter().copied(),
    ));

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_verifier)
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(
            certified_key,
        )));
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(cfg)
}

/// Build a mutual-auth RFC 7250 `rustls::ClientConfig` for QUIC (`canwire/1`).
pub fn build_client_tls_config(
    private_key: &PrivateKey,
    server_public_key: &PublicKey,
) -> Result<rustls::ClientConfig, CryptoError> {
    let provider = crypto_provider();
    let certified_key = private_key.to_certified_key()?;
    let server_verifier = Arc::new(PinnedServerKeyVerifier::new(*server_public_key));

    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(server_verifier)
        .with_client_cert_resolver(Arc::new(AlwaysResolvesClientRawPublicKeys::new(
            certified_key,
        )));
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    Ok(cfg)
}

/// Build a `quinn::ServerConfig` configured with RFC 7250 mutual raw-key authentication.
pub fn build_quinn_server_config(
    private_key: &PrivateKey,
    allowed_peers: &[PublicKey],
) -> Result<quinn::ServerConfig, CryptoError> {
    let tls = build_server_tls_config(private_key, allowed_peers)?;
    let quic_tls = QuicServerConfig::try_from(tls)?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic_tls)))
}

/// Build a `quinn::ClientConfig` configured with RFC 7250 mutual raw-key authentication.
pub fn build_quinn_client_config(
    private_key: &PrivateKey,
    server_public_key: &PublicKey,
) -> Result<quinn::ClientConfig, CryptoError> {
    let tls = build_client_tls_config(private_key, server_public_key)?;
    let quic_tls = QuicClientConfig::try_from(tls)?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_tls)))
}

/// Extract the authenticated peer's Ed25519 [`PublicKey`] from an established QUIC connection.
pub fn peer_public_key(conn: &quinn::Connection) -> Result<PublicKey, CryptoError> {
    let identity = conn
        .peer_identity()
        .ok_or(CryptoError::MissingPeerIdentity)?;
    let certs = identity
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| CryptoError::MissingPeerIdentity)?;
    let first = certs.first().ok_or(CryptoError::MissingPeerIdentity)?;
    PublicKey::from_spki_der(first.as_ref())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    #[test]
    fn keygen_base64_and_spki_round_trip() {
        let sk = PrivateKey::generate().unwrap();
        let sk_b64 = sk.to_base64();
        assert_eq!(sk_b64.len(), 44);

        let sk_parsed = PrivateKey::from_base64(&sk_b64).unwrap();
        let pk = sk.public_key();
        assert_eq!(sk_parsed.public_key(), pk);

        let pk_b64 = pk.to_base64();
        assert_eq!(pk_b64.len(), 44);
        assert_eq!(PublicKey::from_base64(&pk_b64).unwrap(), pk);

        let spki = pk.to_spki_der().unwrap();
        assert_eq!(spki.len(), 44); // 12-byte Ed25519 SPKI header + 32-byte key
        assert_eq!(PublicKey::from_spki_der(spki.as_ref()).unwrap(), pk);

        // Debug output never exposes raw secret bytes
        assert_eq!(format!("{sk:?}"), "PrivateKey(<redacted>)");
    }

    #[test]
    fn key_parsing_rejects_wrong_length() {
        let short = BASE64_STANDARD.encode([1u8; 16]);
        assert!(matches!(
            PrivateKey::from_base64(&short),
            Err(CryptoError::KeyLength(16))
        ));
        assert!(matches!(
            PublicKey::from_base64(&short),
            Err(CryptoError::KeyLength(16))
        ));
    }

    #[tokio::test]
    async fn loopback_quic_mutual_auth_succeeds_for_allowed_peer() {
        let server_sk = PrivateKey::generate().unwrap();
        let server_pk = server_sk.public_key();
        let client_sk = PrivateKey::generate().unwrap();
        let client_pk = client_sk.public_key();

        let server_cfg = build_quinn_server_config(&server_sk, &[client_pk]).unwrap();
        let client_cfg = build_quinn_client_config(&client_sk, &server_pk).unwrap();

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let server = quinn::Endpoint::server(server_cfg, bind_addr).unwrap();
        let server_addr = server.local_addr().unwrap();

        let mut client = quinn::Endpoint::client(bind_addr).unwrap();
        client.set_default_client_config(client_cfg);

        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming connection");
            let conn = incoming.await.expect("server handshake");
            let authed_client = peer_public_key(&conn).expect("client identity");
            (server, conn, authed_client)
        });

        let client_conn = client
            .connect(server_addr, "canwire")
            .unwrap()
            .await
            .expect("client handshake");
        let authed_server = peer_public_key(&client_conn).expect("server identity");

        let (server, server_conn, authed_client) = server_task.await.unwrap();
        assert_eq!(authed_server, server_pk);
        assert_eq!(authed_client, client_pk);

        client_conn.close(0u32.into(), b"done");
        server_conn.close(0u32.into(), b"done");
        client.wait_idle().await;
        server.wait_idle().await;
    }

    #[tokio::test]
    async fn loopback_quic_rejects_unauthorized_client() {
        let server_sk = PrivateKey::generate().unwrap();
        let server_pk = server_sk.public_key();
        let allowed_client_sk = PrivateKey::generate().unwrap();
        let rogue_client_sk = PrivateKey::generate().unwrap();

        let server_cfg =
            build_quinn_server_config(&server_sk, &[allowed_client_sk.public_key()]).unwrap();
        let client_cfg = build_quinn_client_config(&rogue_client_sk, &server_pk).unwrap();

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let server = quinn::Endpoint::server(server_cfg, bind_addr).unwrap();
        let server_addr = server.local_addr().unwrap();

        let mut client = quinn::Endpoint::client(bind_addr).unwrap();
        client.set_default_client_config(client_cfg);

        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming connection");
            let res = incoming.await;
            (server, res)
        });

        let client_res = client.connect(server_addr, "canwire").unwrap().await;
        let (server, server_res) = server_task.await.unwrap();

        assert!(server_res.is_err(), "server must reject rogue client");
        // In QUIC/TLS 1.3, the client may observe `connect()` succeed before the
        // server's TLS alert arrives for the client's Certificate flight; either
        // `connect()` fails directly or the connection is closed immediately by the server.
        if let Ok(conn) = client_res {
            let close_err = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed())
                .await
                .expect("client must observe server TLS alert promptly");
            assert!(
                matches!(close_err, quinn::ConnectionError::ConnectionClosed(_)),
                "expected TLS alert close from server, got {close_err:?}"
            );
        }

        client.wait_idle().await;
        server.wait_idle().await;
    }

    #[tokio::test]
    async fn loopback_quic_rejects_wrong_server_key() {
        let real_server_sk = PrivateKey::generate().unwrap();
        let expected_server_sk = PrivateKey::generate().unwrap();
        let client_sk = PrivateKey::generate().unwrap();

        let server_cfg =
            build_quinn_server_config(&real_server_sk, &[client_sk.public_key()]).unwrap();
        let client_cfg =
            build_quinn_client_config(&client_sk, &expected_server_sk.public_key()).unwrap();

        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        let server = quinn::Endpoint::server(server_cfg, bind_addr).unwrap();
        let server_addr = server.local_addr().unwrap();

        let mut client = quinn::Endpoint::client(bind_addr).unwrap();
        client.set_default_client_config(client_cfg);

        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("incoming connection");
            let res = incoming.await;
            (server, res)
        });

        let client_res = client.connect(server_addr, "canwire").unwrap().await;
        let (server, server_res) = server_task.await.unwrap();

        assert!(client_res.is_err(), "client must reject mismatched server");
        assert!(server_res.is_err(), "server must observe handshake failure");

        client.wait_idle().await;
        server.wait_idle().await;
    }

    #[tokio::test]
    async fn loopback_quic_v4_and_v6only_sockets_accept_simultaneously() {
        let server_sk = PrivateKey::generate().unwrap();
        let server_pk = server_sk.public_key();
        let client4_sk = PrivateKey::generate().unwrap();
        let client4_pk = client4_sk.public_key();
        let client6_sk = PrivateKey::generate().unwrap();
        let client6_pk = client6_sk.public_key();

        let server_cfg = build_quinn_server_config(&server_sk, &[client4_pk, client6_pk]).unwrap();

        // Bind IPv6 socket with IPV6_V6ONLY explicitly enabled, then bind IPv4 on the same port.
        let sock6 = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        sock6.set_only_v6(true).unwrap();
        assert!(sock6.only_v6().unwrap());
        let bind_v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0));
        sock6.bind(&bind_v6.into()).unwrap();
        let std_sock6: std::net::UdpSocket = sock6.into();
        let port = std_sock6.local_addr().unwrap().port();

        let sock4 = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let bind_v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        sock4.bind(&bind_v4.into()).unwrap();
        let std_sock4: std::net::UdpSocket = sock4.into();

        let runtime = quinn::default_runtime().expect("tokio runtime");
        let server6 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg.clone()),
            std_sock6,
            runtime.clone(),
        )
        .unwrap();
        let server4 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            std_sock4,
            runtime.clone(),
        )
        .unwrap();

        let server4_task = tokio::spawn(async move {
            let incoming = server4.accept().await.expect("incoming v4 peer");
            let conn = incoming.await.expect("server v4 handshake");
            let pk = peer_public_key(&conn).expect("v4 peer identity");
            (server4, conn, pk)
        });
        let server6_task = tokio::spawn(async move {
            let incoming = server6.accept().await.expect("incoming v6 peer");
            let conn = incoming.await.expect("server v6 handshake");
            let pk = peer_public_key(&conn).expect("v6 peer identity");
            (server6, conn, pk)
        });

        let mut c4 =
            quinn::Endpoint::client(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        c4.set_default_client_config(build_quinn_client_config(&client4_sk, &server_pk).unwrap());

        let c6_sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        c6_sock.set_only_v6(true).unwrap();
        c6_sock.bind(&bind_v6.into()).unwrap();
        let mut c6 = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            c6_sock.into(),
            runtime,
        )
        .unwrap();
        c6.set_default_client_config(build_quinn_client_config(&client6_sk, &server_pk).unwrap());

        let addr4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let addr6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0));

        let (conn4, conn6) = tokio::try_join!(
            c4.connect(addr4, "canwire").unwrap(),
            c6.connect(addr6, "canwire").unwrap(),
        )
        .expect("both IPv4 and IPv6 clients must connect simultaneously");

        assert_eq!(peer_public_key(&conn4).unwrap(), server_pk);
        assert_eq!(peer_public_key(&conn6).unwrap(), server_pk);

        let (server4, sc4, pk4) = server4_task.await.unwrap();
        let (server6, sc6, pk6) = server6_task.await.unwrap();
        assert_eq!(pk4, client4_pk);
        assert_eq!(pk6, client6_pk);

        conn4.close(0u32.into(), b"done");
        conn6.close(0u32.into(), b"done");
        sc4.close(0u32.into(), b"done");
        sc6.close(0u32.into(), b"done");
        c4.wait_idle().await;
        c6.wait_idle().await;
        server4.wait_idle().await;
        server6.wait_idle().await;
    }
}
