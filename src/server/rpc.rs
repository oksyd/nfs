use std::net::SocketAddr;

use super::{Credentials, Shared};
use crate::xdr::{Decoder, Encoder};

#[derive(Debug)]
pub(super) enum RpcError {
    ProcedureUnavailable,
    GarbageArgs,
    SystemError,
}

impl From<crate::xdr::Error> for RpcError {
    fn from(_: crate::xdr::Error) -> Self {
        Self::GarbageArgs
    }
}

pub(super) fn accepted(xid: u32, status: u32, body: &[u8]) -> Vec<u8> {
    accepted_with_verifier(xid, status, 0, &[], body)
}

pub(super) fn accepted_with_verifier(
    xid: u32,
    status: u32,
    flavor: u32,
    verifier: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let mut e = Encoder::new();
    for value in [xid, 1, 0, flavor] {
        e.write_u32(value);
    }
    if e.write_opaque(verifier, 400).is_err() {
        return denied(xid, 1, &[14]);
    }
    e.write_u32(status);
    let mut result = e.into_bytes();
    result.extend_from_slice(body);
    result
}

pub(super) fn denied(xid: u32, reason: u32, detail: &[u32]) -> Vec<u8> {
    let mut e = Encoder::new();
    for value in [xid, 1, 1, reason] {
        e.write_u32(value);
    }
    for value in detail {
        e.write_u32(*value);
    }
    e.into_bytes()
}

fn credentials(flavor: u32, body: &[u8]) -> std::result::Result<Credentials, u32> {
    if flavor == 0 && body.is_empty() {
        return Ok(Credentials {
            uid: 65534,
            gid: 65534,
            groups: Vec::new(),
        });
    }
    if flavor != 1 {
        return Err(5);
    } // AUTH_TOOWEAK
    let parse = || -> crate::xdr::Result<Credentials> {
        let mut d = Decoder::new(body);
        d.read_u32()?; // timestamp is not an authentication proof
        d.read_opaque(255)?; // machine name is informational
        let cred = Credentials {
            uid: d.read_u32()?,
            gid: d.read_u32()?,
            groups: d.read_array::<u32>(16)?,
        };
        d.finish()?;
        Ok(cred)
    };
    let cred = parse().map_err(|_| 1u32)?; // AUTH_BADCRED
    if cred.uid == u32::MAX || cred.gid == u32::MAX || cred.groups.contains(&u32::MAX) {
        return Err(1); // Unix ownership APIs reserve this sentinel for "unchanged".
    }
    Ok(cred)
}

#[cfg(test)]
#[allow(dead_code)] // Retained for direct dispatcher fixtures.
pub(super) fn dispatch(shared: &Shared, peer: SocketAddr, record: &[u8]) -> Vec<u8> {
    dispatch_on(shared, peer, shared.address, false, false, record)
}

pub(super) fn dispatch_on(
    shared: &Shared,
    peer: SocketAddr,
    local: SocketAddr,
    discovery_only: bool,
    udp: bool,
    record: &[u8],
) -> Vec<u8> {
    let mut d = Decoder::new(record);
    let Ok(xid) = d.read_u32() else {
        return Vec::new();
    };
    let Ok(kind) = d.read_u32() else {
        return accepted(xid, 4, &[]);
    };
    if kind != 0 {
        return Vec::new();
    }
    let Ok(rpc_version) = d.read_u32() else {
        return accepted(xid, 4, &[]);
    };
    if rpc_version != 2 {
        return denied(xid, 0, &[2, 2]);
    }
    let header = (|| -> crate::xdr::Result<_> {
        let program = d.read_u32()?;
        let version = d.read_u32()?;
        let procedure = d.read_u32()?;
        let flavor = d.read_u32()?;
        let body = d.read_opaque(400)?;
        let signed_end = d.position();
        Ok((
            program,
            version,
            procedure,
            flavor,
            body,
            signed_end,
            d.read_u32()?,
            d.read_opaque(400)?,
        ))
    })();
    let Ok((program, version, procedure, flavor, body, signed_end, verifier_flavor, verifier)) =
        header
    else {
        return accepted(xid, 4, &[]);
    };
    #[cfg(feature = "tls")]
    if flavor == crate::tls::AUTH_TLS {
        return denied(xid, 1, &[1]); // AUTH_BADCRED outside the initial NULL probe.
    }
    #[cfg(feature = "tls")]
    if shared.options.tls.is_some()
        && (program == 100024 || (program == 100021 && !matches!(procedure, 0 | 1 | 4 | 22 | 23)))
    {
        return accepted(xid, 3, &[]); // No cleartext reverse calls.
    }
    if discovery_only && program != 100000 {
        return accepted(xid, 1, &[]); // The discovery listener hosts only RPCBIND.
    }
    let minimum = if shared.options.nfsv2 { 2u32 } else { 3u32 };
    if udp && program == 100003 && !(minimum..=3).contains(&version) {
        return accepted(
            xid,
            2,
            &[minimum.to_be_bytes(), 3u32.to_be_bytes()].concat(),
        );
    }
    if matches!(program, 100003 | 100005 | 100011 | 100021 | 100227)
        && procedure != 0
        && shared.options.require_reserved_port
        && peer.port() >= 1024
    {
        return denied(xid, 1, &[5]);
    }
    let mut datagram;
    let shared = if udp {
        datagram = shared.clone();
        datagram.options.datagram = true;
        datagram.options.max_io_size = datagram.options.max_io_size.min(60 * 1024);
        &datagram
    } else {
        shared
    };
    let args = &record[d.position()..];
    if flavor == crate::rpcsec_gss::RPCSEC_GSS {
        return match &shared.security {
            Some(security) => security.dispatch(
                shared,
                super::security::Call {
                    peer,
                    xid,
                    program,
                    version,
                    procedure,
                    credential: body,
                    signed_header: &record[..signed_end],
                    verifier_flavor,
                    verifier,
                    args,
                },
            ),
            None => denied(xid, 1, &[5]),
        };
    }
    let mut cred = match credentials(flavor, body) {
        Ok(cred) => cred,
        Err(status) => return denied(xid, 1, &[status]),
    };
    if verifier_flavor != 0 || !verifier.is_empty() {
        return denied(xid, 1, &[3]);
    }
    if matches!(program, 100003 | 100011 | 100021 | 100227) && procedure != 0 && flavor != 1 {
        return denied(xid, 1, &[5]);
    }
    if matches!(program, 100003 | 100011 | 100021 | 100227)
        && procedure != 0
        && shared
            .security
            .as_ref()
            .is_some_and(|security| !security.allows_auth_sys())
    {
        return denied(xid, 1, &[5]);
    }
    squash(shared, &mut cred);
    let (status, body) = application_on(
        shared,
        (peer, local),
        &cred,
        program,
        version,
        procedure,
        args,
        None,
    );
    accepted(xid, status, &body)
}

pub(super) fn squash(shared: &Shared, cred: &mut Credentials) {
    if shared.exports.is_none() {
        let (anonuid, anongid) = shared.options.anonymous;
        let policy = super::ExportPolicy {
            anonuid,
            anongid,
            root_squash: shared.options.root_squash,
            all_squash: shared.options.all_squash,
            ..Default::default()
        };
        policy.map_in_place(cred);
    }
}

#[allow(clippy::too_many_arguments)] // RPC routing fields plus verified protection level.
pub(super) fn application_authenticated(
    shared: &Shared,
    peer: SocketAddr,
    cred: &Credentials,
    program: u32,
    version: u32,
    procedure: u32,
    args: &[u8],
    service: Option<super::security::Authenticated<'_>>,
) -> (u32, Vec<u8>) {
    let local = if shared.options.rdma {
        shared.address
    } else {
        shared
            .callbacks
            .local_address(peer)
            .unwrap_or(shared.address)
    };
    application_on(
        shared,
        (peer, local),
        cred,
        program,
        version,
        procedure,
        args,
        service,
    )
}

#[allow(clippy::too_many_arguments)] // RPC routing fields plus verified protection level.
fn application_on(
    shared: &Shared,
    (peer, local): (SocketAddr, SocketAddr),
    cred: &Credentials,
    program: u32,
    version: u32,
    procedure: u32,
    args: &[u8],
    service: Option<super::security::Authenticated<'_>>,
) -> (u32, Vec<u8>) {
    // Select an export only after the RPC credential and protection level
    // have been verified. MOUNT discovers the allowed NFS flavors separately.
    let scoped;
    let shared = if shared.exports.is_some() {
        let flavor = (program != 100005).then(|| {
            service
                .as_ref()
                .map_or(crate::rpc::AUTH_SYS, |s| 390002 + s.service as u32)
        });
        scoped = shared.for_peer(peer, flavor);
        &scoped
    } else {
        shared
    };
    // A configured DS grants access only through its pNFS authorization path.
    // Do not expose the underlying filesystem through MOUNT, NFSv3 or NLM.
    if shared
        .distributed
        .as_ref()
        .is_some_and(|runtime| runtime.is_data())
    {
        if program == 100003 && version != 4 {
            return (2, [4u32.to_be_bytes(), 4u32.to_be_bytes()].concat());
        }
        if !matches!(program, 100000 | 100003) {
            return (1, Vec::new());
        }
    }
    let (low, high) = match program {
        100000 => (2u32, 4u32),
        100003 if shared.options.nfsv2 => (2, 4),
        100003 => (3, 4),
        100005 if shared.options.nfsv2 => (1, 3),
        100005 => (3, 3),
        100011 if shared.quota.is_some() => (1, 2),
        100227 if shared.fs.supports_posix_acl() => (3, 3),
        100021 => (4, 4),
        100024 => (1, 1),
        _ => return (1, Vec::new()),
    };
    if !(low..=high).contains(&version) || (program == 100005 && version == 2) {
        return (2, [low.to_be_bytes(), high.to_be_bytes()].concat());
    }
    let result = match (program, version) {
        (100000, version) => super::portmap::dispatch(
            shared,
            local,
            shared.options.datagram,
            version,
            procedure,
            args,
        ),
        (100005, 1 | 3) => super::v3::mount(shared, peer, cred, procedure, args, version == 1),
        (100003, 2) => super::v2::dispatch(shared, cred, procedure, args).inspect(|reply| {
            shared.audit(
                peer,
                2,
                procedure,
                cred.uid,
                None,
                Decoder::new(reply).read_u32().unwrap_or(0),
            );
        }),
        (100011, version) => super::quota::dispatch(
            shared,
            peer,
            cred,
            version,
            procedure,
            args,
            service.as_ref(),
        ),
        (100227, 3) => super::v3::acl::dispatch(shared, cred, procedure, args),
        (100003, 3) => super::v3::dispatch(shared, cred, procedure, args).inspect(|reply| {
            let name = shared
                .management
                .has_audit_sink()
                .then(|| super::v3::audit_name(procedure, args))
                .flatten();
            let status = Decoder::new(reply).read_u32().unwrap_or(0);
            shared.audit(peer, 3, procedure, cred.uid, name.as_deref(), status);
        }),
        (100003, 4) => {
            super::v4::dispatch_authenticated(shared, cred, Some(peer), procedure, args, service)
        }
        (100021, 4) => super::nlm::dispatch(shared, peer, cred, procedure, args),
        (100024, 1) => super::nlm::nsm(shared, peer, procedure, args),
        _ => unreachable!(),
    };
    match result {
        Ok(body) => (0, body),
        Err(RpcError::ProcedureUnavailable) => (3, Vec::new()),
        Err(RpcError::GarbageArgs) => (4, Vec::new()),
        Err(RpcError::SystemError) => (5, Vec::new()),
    }
}
