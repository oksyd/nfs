//! Transport selection for NFSv3, MOUNT, portmapper, and NLM.

/// ONC RPC transport. TCP is the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Transport {
    /// Stream RPC with record framing. The same connection carries successive requests.
    #[default]
    Tcp,
    /// Datagram RPC. Transfer sizes are capped at 60 KiB, including headroom
    /// for RPC and NFS headers. Requests with unknown outcomes are not retried.
    Udp,
}

impl Transport {
    pub(crate) fn protocol(self) -> u32 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
    #[cfg(any(feature = "blocking", feature = "tokio"))]
    pub(crate) fn transfer_limit(self, requested: u32) -> u32 {
        match self {
            Self::Tcp => requested,
            Self::Udp => requested.min(60 * 1024),
        }
    }
}

pub(crate) const MAX_DATAGRAM: usize = 65_507;

pub(crate) fn check_request_size(request: &[u8]) -> crate::Result<()> {
    if request.len() > MAX_DATAGRAM {
        return Err(crate::Error::RpcRecordTooLarge {
            len: request.len(),
            max: MAX_DATAGRAM,
        });
    }
    Ok(())
}

pub(crate) fn matching_xid(reply: &[u8], xid: u32) -> bool {
    reply
        .get(..4)
        .is_some_and(|bytes| bytes == xid.to_be_bytes())
}
