//! TLS on the shared RPC listener, with separate client and server identities.
#![cfg(all(
    target_os = "linux",
    target_env = "gnu",
    feature = "server",
    feature = "blocking",
    feature = "tls"
))]

use nfs::{
    server::{LocalFileSystem, Server},
    tls::{
        self,
        rustls::{
            self, RootCertStore, pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
        },
    },
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn config(name: &str, mutual: bool) -> (tls::ServerConfig, tls::ClientConfig) {
    // Only the loopback tests select ring. Applications supply their own provider.
    #[allow(
        deprecated,
        reason = "exercise the non-PQ ring provider in test fixtures"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rcgen::generate_simple_self_signed(vec!["files.example.org".into()]).unwrap();
    let client = rcgen::generate_simple_self_signed(vec!["client.example.org".into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.der().clone()).unwrap();
    let mut clients = RootCertStore::empty();
    clients.add(client.cert.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(clients), provider.clone())
        .build()
        .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![server.cert.der().clone()],
            PrivatePkcs8KeyDer::from(server.signing_key.serialize_der()).into(),
        )
        .unwrap();
    let auth = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let client = if mutual {
        auth.with_client_auth_cert(
            vec![client.cert.der().clone()],
            PrivatePkcs8KeyDer::from(client.signing_key.serialize_der()).into(),
        )
        .unwrap()
    } else {
        auth.with_no_client_auth()
    };
    (
        tls::ServerConfig::new(server),
        tls::ClientConfig::new(name, client).unwrap(),
    )
}
fn start(config: Option<tls::ServerConfig>) -> (Fixture, Server) {
    let mut random = [0; 8];
    getrandom::fill(&mut random).unwrap();
    let path = std::env::temp_dir().join(format!("nfs-rpc-tls-{}", u64::from_le_bytes(random)));
    fs::create_dir(&path).unwrap();
    fs::write(path.join("file"), vec![3; 131072]).unwrap();
    let server = Server::builder(LocalFileSystem::new(&path).unwrap())
        .root_squash(false)
        .rpcbind("127.0.0.1:0".parse().unwrap())
        .request_timeout(Duration::from_secs(4));
    let server = if let Some(config) = config {
        server.tls(config)
    } else {
        server
    };
    (Fixture(path), server.bind("127.0.0.1:0").unwrap())
}
#[test]
fn mutual_tls_mount_nlm_read_write_reconnect_and_parallel_slots() {
    let (server_tls, tls) = config("files.example.org", true);
    let (root, server) = start(Some(server_tls));
    let port = server.local_addr().port();
    let mut v3 = nfs::v3::blocking::Client::builder("127.0.0.1", "/export")
        .tls(tls.clone())
        .rpcbind_port(server.rpcbind_addr().unwrap().port())
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .unwrap();
    let lock = v3.lock("/file", true, 0, 0).unwrap();
    v3.reconnect().unwrap();
    v3.unlock(&lock).unwrap();
    v3.write("/v3", b"protected").unwrap();
    assert_eq!(fs::read(root.0.join("v3")).unwrap(), b"protected");
    v3.unmount().unwrap();
    for minor in 0..=2 {
        let mut v4 = nfs::v4::blocking::Client::builder("127.0.0.1")
            .tls(tls.clone())
            .port(port)
            .max_minor_version(minor)
            .session_slots(3)
            .read_size(16384)
            .automatic_lease_renewal(true)
            .timeout(Some(Duration::from_secs(3)))
            .connect()
            .unwrap();
        if minor > 0 {
            assert!(v4.session_slots() > 1);
        }
        v4.reconnect().unwrap();
        assert_eq!(
            v4.read_range_parallel("/export/file", 0, 131072).unwrap(),
            vec![3; 131072]
        );
        v4.write("/export/v4", b"over tls").unwrap();
        v4.shutdown().unwrap();
    }
    assert_eq!(fs::read(root.0.join("v4")).unwrap(), b"over tls");
    server.shutdown().unwrap();
}
#[test]
fn rejects_invalid_peers_cleartext_and_downgrade() {
    for (name, mutual) in [
        ("files.example.org", false),
        ("wrong-host.example.org", true),
    ] {
        let (server_tls, tls) = config(name, mutual);
        let (_root, server) = start(Some(server_tls));
        let builder = nfs::v4::blocking::Client::builder("127.0.0.1")
            .port(server.local_addr().port())
            .timeout(Some(Duration::from_secs(2)));
        assert!(builder.clone().connect().is_err());
        assert!(builder.tls(tls).connect().is_err());
        server.shutdown().unwrap();
    }
    let (_root, server) = start(None);
    let (_, tls) = config("files.example.org", true);
    assert!(
        nfs::v4::blocking::Client::builder("127.0.0.1")
            .tls(tls.clone())
            .port(server.local_addr().port())
            .connect()
            .is_err()
    );
    let v3 = nfs::v3::blocking::Client::builder("127.0.0.1", "/export").tls(tls.clone());
    assert!(
        v3.clone()
            .rpcbind_port(server.rpcbind_addr().unwrap().port())
            .connect()
            .is_err()
    );
    assert!(
        v3.mount_port(1)
            .nfs_port(1)
            .transport(nfs::v3::Transport::Udp)
            .connect()
            .is_err()
    );
    server.shutdown().unwrap();
}
#[cfg(feature = "tokio-tls")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_tls_reconnects_for_both_protocols() {
    let (server_tls, tls) = config("files.example.org", true);
    let (_root, server) = start(Some(server_tls));
    let port = server.local_addr().port();
    let mut v3 = nfs::v3::tokio::Client::builder("127.0.0.1", "/export")
        .tls(tls.clone())
        .nfs_port(port)
        .mount_port(port)
        .nlm_port(port)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await
        .unwrap();
    let lock = v3.lock("/file", true, 0, 0).await.unwrap();
    v3.reconnect().await.unwrap();
    v3.unlock(&lock).await.unwrap();
    v3.write("/v3", b"private").await.unwrap();
    v3.unmount().await.unwrap();
    let mut v4 = nfs::v4::tokio::Client::builder("127.0.0.1")
        .tls(tls)
        .port(port)
        .session_slots(3)
        .read_size(16384)
        .timeout(Some(Duration::from_secs(3)))
        .connect()
        .await
        .unwrap();
    v4.reconnect().await.unwrap();
    assert_eq!(v4.read("/export/v3").await.unwrap(), b"private");
    assert_eq!(
        v4.read_range_parallel("/export/file", 0, 131072)
            .await
            .unwrap(),
        vec![3; 131072]
    );
    v4.shutdown().await.unwrap();
    server.shutdown().unwrap();
}
