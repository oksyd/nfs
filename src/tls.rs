//! RPC-with-TLS for NFS over TCP (RFC 9289).
//!
//! Enable `tls` for blocking clients and the server, or `tokio-tls` for Tokio.
//! Supply a rustls 0.23 crypto provider in your application. Construct your
//! rustls configuration with TLS 1.3 only, trusted roots, and real certificates.
//! For mutual authentication configure client certificates and use the server's
//! `WebPkiClientVerifier`. For optional client certificates, build that verifier
//! with `allow_unauthenticated()`. TLS authenticates hosts. RPC credentials and
//! export rules continue to determine user access.
//!
//! A configured endpoint requires the AUTH_TLS probe, TLS 1.3 and the `sunrpc`
//! ALPN protocol. A failed negotiation terminates the connection. No user RPC
//! is sent in cleartext. Use separate listeners for cleartext clients.
//! This mode excludes UDP, RPCSEC_GSS and reverse callback channels.
//!
//! ```no_run
//! # #[cfg(feature = "blocking")]
//! # fn download(config: nfs::tls::rustls::ClientConfig) -> nfs::Result<()> {
//! let tls = nfs::tls::ClientConfig::new("files.example.org", config)?;
//! let mut client = nfs::v4::blocking::Client::builder("files.example.org")
//!     .tls(tls)
//!     .initial_path("/export")
//!     .connect()?;
//! client.read_to_writer("/export/report", &mut std::io::stdout())?;
//! client.shutdown()
//! # }
//! ```

use crate::{Error, Result};
pub use rustls;
use rustls::pki_types::ServerName;
use std::sync::Arc;

const ALPN: &[u8] = b"sunrpc";
pub(crate) const AUTH_TLS: u32 = 7;
pub(crate) const START: &[u8; 8] = b"STARTTLS";

/// Server certificate identity and rustls policy reused for each RPC connection.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub(crate) name: ServerName<'static>,
    pub(crate) config: Arc<rustls::ClientConfig>,
}

impl ClientConfig {
    /// Configures the expected server DNS name or IP address, disables early
    /// data and requests the SunRPC ALPN protocol.
    ///
    /// # Errors
    ///
    /// Returns an error if the server identity is malformed.
    pub fn new(name: impl Into<String>, mut config: rustls::ClientConfig) -> Result<Self> {
        let name = ServerName::try_from(name.into())
            .map_err(|_| Error::Protocol("invalid TLS server identity".into()))?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.enable_early_data = false;
        Ok(Self {
            name,
            config: Arc::new(config),
        })
    }
}

/// Listener TLS policy. The application selects the client certificate verifier.
#[cfg(feature = "server")]
#[derive(Clone, Debug)]
pub struct ServerConfig(pub(crate) Arc<rustls::ServerConfig>);

#[cfg(feature = "server")]
impl ServerConfig {
    /// Configures the SunRPC ALPN protocol and disables early data. Supply a
    /// TLS 1.3 configuration that requests client certificates.
    pub fn new(mut config: rustls::ServerConfig) -> Self {
        config.alpn_protocols = vec![ALPN.to_vec()];
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
        Self(Arc::new(config))
    }
}

pub(crate) fn check(conn: &rustls::CommonState) -> Result<()> {
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
        || conn.alpn_protocol() != Some(ALPN)
    {
        return Err(Error::Protocol(
            "RPC requires TLS 1.3 with sunrpc ALPN".into(),
        ));
    }
    Ok(())
}

pub(crate) fn probe(xid: u32, program: u32, version: u32) -> Vec<u8> {
    [xid, 0, 2, program, version, 0, AUTH_TLS, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}

pub(crate) fn verify(xid: u32, reply: &[u8]) -> Result<()> {
    let mut d = crate::xdr::Decoder::new(reply);
    if d.read_u32()? != xid
        || d.read_u32()? != 1
        || d.read_u32()? != 0
        || d.read_u32()? != 0
        || d.read_opaque(400)? != START
    {
        return Err(Error::Protocol("server refused RPC-with-TLS".into()));
    }
    match d.read_u32()? {
        0 | 1 | 3..=5 => (),
        2 => {
            d.read_u32()?;
            d.read_u32()?;
        }
        _ => {
            return Err(Error::Protocol(
                "invalid RPC-with-TLS probe response".into(),
            ));
        }
    }
    d.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_probe_and_no_downgrade() {
        let request = probe(41, 100003, 4);
        assert_eq!(request.len(), 40);
        assert_eq!(&request[24..28], &7u32.to_be_bytes());
        let mut e = crate::xdr::Encoder::new();
        for field in [41, 1, 0, 0] {
            e.write_u32(field);
        }
        e.write_opaque(START, 400).unwrap();
        e.write_u32(0);
        let mut reply = e.into_bytes();
        verify(41, &reply).unwrap();
        assert!(verify(42, &reply).is_err());
        for len in 0..reply.len() {
            assert!(verify(41, &reply[..len]).is_err());
        }
        reply.push(0);
        assert!(verify(41, &reply).is_err());
        reply.pop();
        reply[20] ^= 1;
        assert!(verify(41, &reply).is_err());
    }
}
