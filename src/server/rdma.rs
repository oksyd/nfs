//! RPC-over-RDMA v1 responder. Parse and bound every list before posting verbs.
use super::{MAX_RECORD_SIZE, Server};
use crate::rdma::{ERROR, MSG, NOMSG, RemoteMemory, header};
use crate::xdr::Decoder;
use crate::{Error, Result};
use std::net::SocketAddr;

mod chunks;
use chunks::{Chunk, invalid};
const MAX_SEGMENTS: usize = 128;

fn transport_error(xid: u32, version: u32) -> Vec<u8> {
    let mut e = header(xid, version, ERROR);
    if version != 1 {
        e.write_u32(1);
        e.write_u32(1);
        e.write_u32(1);
    } else {
        e.write_u32(2);
    }
    e.into_bytes()
}

struct Call<'a> {
    reads: Vec<chunks::Read>,
    writes: Vec<Chunk>,
    reply: Chunk,
    inline: &'a [u8],
}
fn parse(message: &[u8]) -> Result<Call<'_>> {
    let mut d = Decoder::new(&message[8..]);
    if d.read_u32()? == 0 {
        return Err(invalid());
    }
    let procedure = d.read_u32()?;
    let reads = chunks::read_list(&mut d)?;
    let mut limit = MAX_SEGMENTS;
    let mut writes = Vec::new();
    while d.read_bool()? {
        if writes.len() == 64 {
            return Err(invalid());
        }
        writes.push(chunks::segments(&mut d, &mut limit)?);
    }
    let reply = if d.read_bool()? {
        let list = chunks::segments(&mut d, &mut limit)?;
        if list.is_empty() {
            return Err(invalid());
        }
        list
    } else {
        Vec::new()
    };
    let inline = &message[d.position() + 8..];
    let zero = reads.first().is_some_and(|r| r.position == 0);
    match procedure {
        MSG if !zero
            && (8..=MAX_RECORD_SIZE).contains(&inline.len())
            && inline.len().is_multiple_of(4) => {}
        NOMSG if zero && inline.is_empty() => {}
        _ => return Err(invalid()),
    }
    Ok(Call {
        reads,
        writes,
        reply,
        inline,
    })
}

impl Server {
    /// Processes one RPC-over-RDMA v1 Send with a negotiated inline threshold.
    ///
    /// Use trusted connection metadata for both addresses and post the returned
    /// bytes as one Send on that connection. `None` means silently discard the
    /// message. Limit concurrent connections and enforce completion timeouts
    /// in the provider. The same export, RPC security, failover, request rate
    /// and replay policies apply as on TCP. TLS-only servers reject this path.
    /// Supports whole messages and separate NFS WRITE, SYMLINK, READ and
    /// READLINK payloads using Read and Write chunks. A per-message
    /// provider cannot identify persistent transports. This path does not
    /// bind TCP callback channels or accept explicitly bound NFSv4 sessions.
    ///
    /// # Errors
    /// Returns provider completion errors, invalid local configuration or
    /// failover errors. Close the connection on an error. A request may have
    /// executed even if its Reply transfer failed.
    pub fn handle_rdma(
        &self,
        peer: SocketAddr,
        local: SocketAddr,
        inline_limit: usize,
        message: &[u8],
        memory: &mut impl RemoteMemory,
    ) -> Result<Option<Vec<u8>>> {
        let shared = &self.shared;
        #[cfg(feature = "tls")]
        if shared.options.tls.is_some() {
            return Err(Error::Protocol("RPC-with-TLS requires TCP".into()));
        }
        if inline_limit < 1024 {
            return Err(Error::Protocol("invalid RDMA inline limit".into()));
        }
        if message.len() < 28
            || (!shared.options.allowed_clients.is_empty()
                && !shared.options.allowed_clients.contains(&peer.ip()))
            || !shared.admit(peer.ip(), &self.control)
        {
            return Ok(None);
        }
        shared.check_failover()?;
        let mut d = Decoder::new(message);
        let xid = d.read_u32()?;
        let version = d.read_u32()?;
        let reject = || Ok(Some(transport_error(xid, version)));
        if version != 1 || message.len() > inline_limit {
            return reject();
        }
        let Ok(call) = parse(message) else {
            return reject();
        };
        let header_len = 28
            + call.writes.iter().map(|w| 8 + 16 * w.len()).sum::<usize>()
            + if call.reply.is_empty() {
                0
            } else {
                4 + 16 * call.reply.len()
            };
        if header_len > inline_limit {
            return reject();
        }
        let Some(full) = chunks::restore(&call.reads, call.inline, memory)? else {
            return reject();
        };
        let record = full.as_slice();
        let route = if !call.writes.is_empty() || call.reads.iter().any(|r| r.position != 0) {
            let Ok(route) = chunks::classify(record, &call.reads) else {
                return reject();
            };
            route
        } else {
            (0, 0)
        };
        if record[..4] != xid.to_be_bytes() || record[4..8] != [0; 4] {
            return reject();
        }
        let mut view = (**shared).clone();
        view.options.rdma = true;
        view.address = local;
        let (reply, duplicate) = shared.replay.call(&view, peer, local, false, record);
        shared.account_rdma(record, &reply, duplicate);
        if reply.is_empty() {
            return Ok(None);
        }
        let long = !call.reply.is_empty();
        let reduced;
        let (payload, fields) = if call.writes.is_empty() {
            (reply.as_slice(), Vec::new())
        } else {
            let Ok((bytes, data)) = chunks::reduce(route, &reply, &call.writes) else {
                return reject();
            };
            reduced = bytes;
            (reduced.as_slice(), data)
        };
        if long && !chunks::fits(&call.reply, payload)
            || !long && header_len + payload.len() > inline_limit
        {
            return reject();
        }
        let mut e = header(xid, 1, if long { NOMSG } else { MSG });
        e.write_bool(false);
        for (segments, data) in call.writes.iter().zip(fields) {
            e.write_bool(true);
            chunks::write(&mut e, segments, data, memory)?;
        }
        e.write_bool(false);
        e.write_bool(long);
        if long {
            chunks::write(&mut e, &call.reply, payload, memory)?;
        } else {
            e.write_fixed_opaque(payload);
        }
        Ok(Some(e.into_bytes()))
    }
}
