//! Datagram ONC RPC. Each socket has a single worker so retransmits cannot
//! race an in-flight mutation or create an unbounded queue of backend calls.

use super::{Control, ServerBuilder, Shared, rpc};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_DATAGRAM: usize = 65_507;

impl ServerBuilder {
    /// Also serve NFSv3, NFSACL, MOUNT, NLM, NSM and RPC discovery over UDP, using the
    /// same addresses and ports as TCP. Disabled by default. Enable only on a
    /// trusted network. UDP source addresses can be spoofed.
    ///
    /// UDP I/O is capped at 60 KiB. Each socket serializes calls and uses a
    /// bounded cache for matching retransmissions of successful mutations.
    /// NFSv4 remains TCP-only.
    pub fn udp(mut self, enabled: bool) -> Self {
        self.options.udp = enabled;
        self
    }
}

pub(super) struct Listener {
    socket: UdpSocket,
    address: SocketAddr,
    discovery_only: bool,
}

pub(super) fn bind(
    enabled: bool,
    service: SocketAddr,
    discovery: Option<SocketAddr>,
) -> io::Result<Vec<Listener>> {
    let mut listeners = Vec::new();
    if enabled {
        for address in [Some(service), discovery].into_iter().flatten() {
            let socket = UdpSocket::bind(address)?;
            socket.set_read_timeout(Some(Duration::from_millis(100)))?;
            #[cfg(target_os = "linux")]
            if address.ip().is_unspecified() {
                pktinfo::enable(&socket, address)?;
            }
            listeners.push(Listener {
                socket,
                address,
                discovery_only: address != service,
            });
        }
    }
    Ok(listeners)
}

pub(super) struct Workers {
    control: Arc<Control>,
    threads: Vec<JoinHandle<()>>,
}

impl Workers {
    pub(super) fn start(
        sockets: Vec<Listener>,
        shared: &Arc<Shared>,
        control: &Arc<Control>,
    ) -> io::Result<Self> {
        let mut workers = Self {
            control: control.clone(),
            threads: Vec::new(),
        };
        for listener in sockets {
            listener.socket.set_write_timeout(Some(
                shared
                    .options
                    .request_timeout
                    .min(Duration::from_millis(200)),
            ))?;
            let shared = shared.clone();
            let control = control.clone();
            let worker = thread::Builder::new()
                .name("nfs-udp".into())
                .spawn(move || listener.serve(&shared, &control))?;
            workers.threads.push(worker);
        }
        Ok(workers)
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        // This also covers a partial failure while starting the workers.
        self.control.stop();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

impl Listener {
    fn receive(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        #[cfg(target_os = "linux")]
        if self.address.ip().is_unspecified() {
            return pktinfo::receive(&self.socket, self.address, buffer);
        }
        let (len, peer) = self.socket.recv_from(buffer)?;
        Ok((len, peer, self.address))
    }

    fn send(&self, local: SocketAddr, peer: SocketAddr, reply: &[u8]) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        if self.address.ip().is_unspecified() {
            return pktinfo::send(&self.socket, local, peer, reply);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = local;
        self.socket.send_to(reply, peer)
    }

    fn serve(self, shared: &Shared, control: &Control) {
        // One extra byte detects truncation even on transports with larger MTUs.
        let mut buffer = vec![0u8; MAX_DATAGRAM + 1];
        while !control.stopped.load(Ordering::Acquire) {
            let (len, peer, local) = match self.receive(&mut buffer) {
                Ok(packet) => packet,
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::InvalidData
                    ) =>
                {
                    continue;
                }
                // Asynchronous UDP errors for an earlier reply must not
                // disable the service for all other peers.
                Err(_) => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };
            if !(40..=MAX_DATAGRAM).contains(&len)
                || control.stopped.load(Ordering::Acquire)
                || (!shared.options.allowed_clients.is_empty()
                    && !shared.options.allowed_clients.contains(&peer.ip()))
                || !shared.admit_udp(peer.ip(), control)
                || shared.check_failover().is_err()
            {
                continue;
            }
            let record = &buffer[..len];
            let (mut reply, duplicate) =
                shared
                    .replay
                    .dispatch(shared, peer, local, self.discovery_only, true, record);
            if reply.is_empty() {
                continue;
            }
            if reply.len() > MAX_DATAGRAM {
                // Never send a truncated or partially encoded RPC reply.
                let xid = u32::from_be_bytes(record[..4].try_into().unwrap());
                reply = rpc::accepted(xid, 5, &[]);
            }
            shared.account(peer, record, &reply, duplicate, true);
            let _ = self.send(local, peer, &reply);
        }
    }
}

// On Linux an unconnected UDP socket bound to INADDR_ANY normally selects
// the source address by routing the reply. A connected client will discard
// that reply if it addressed a different interface. Preserve the original
// destination for both RPCBIND universal addresses and datagram replies.
#[cfg(target_os = "linux")]
mod pktinfo {
    use super::*;
    use socket2::SockAddr;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::os::fd::AsRawFd;
    use std::ptr;

    pub(super) fn enable(socket: &UdpSocket, local: SocketAddr) -> io::Result<()> {
        let (level, name) = if local.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        };
        let on: libc::c_int = 1;
        // SAFETY: socket is live and on is a correctly sized integer option.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                ptr::addr_of!(on).cast(),
                size_of_val(&on) as _,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // Alignment must accommodate cmsghdr, which starts with a native size_t.
    type ControlData = [usize; 16];

    pub(super) fn receive(
        socket: &UdpSocket,
        address: SocketAddr,
        buffer: &mut [u8],
    ) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        let mut control: ControlData = [0; 16];
        let mut data = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: recvmsg fills the peer storage and the two live, aligned
        // buffers up to their advertised sizes. No pointers escape this scope.
        let (len, peer, local) = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut data;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = size_of_val(&control) as _;
            let (len, peer) = SockAddr::try_init(|addr, len| {
                msg.msg_name = addr.cast();
                msg.msg_namelen = *len;
                let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, 0);
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                *len = msg.msg_namelen;
                Ok(n as usize)
            })?;
            if msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // This socket enables only one control message. Validate its
            // type and size before reading the corresponding packet info.
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() || (*cmsg).cmsg_len > msg.msg_controllen {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let local = match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
                    if (*cmsg).cmsg_len
                        == libc::CMSG_LEN(size_of::<libc::in_pktinfo>() as _) as _ =>
                {
                    let info = libc::CMSG_DATA(cmsg)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    let ip = Ipv4Addr::from(info.ipi_spec_dst.s_addr.to_ne_bytes());
                    SocketAddr::new(ip.into(), address.port())
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                    if (*cmsg).cmsg_len
                        == libc::CMSG_LEN(size_of::<libc::in6_pktinfo>() as _) as _ =>
                {
                    let info = libc::CMSG_DATA(cmsg)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    let ip = Ipv6Addr::from(info.ipi6_addr.s6_addr);
                    let scope = if ip.is_unicast_link_local() {
                        info.ipi6_ifindex
                    } else {
                        0
                    };
                    SocketAddr::V6(SocketAddrV6::new(ip, address.port(), 0, scope))
                }
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            (len, peer, local)
        };
        let peer = peer.as_socket().ok_or(io::ErrorKind::InvalidData)?;
        Ok((len, peer, local))
    }

    pub(super) fn send(
        socket: &UdpSocket,
        local: SocketAddr,
        peer: SocketAddr,
        reply: &[u8],
    ) -> io::Result<usize> {
        let addr = SockAddr::from(peer);
        let mut control: ControlData = [0; 16];
        let mut data = libc::iovec {
            iov_base: reply.as_ptr().cast_mut().cast(),
            iov_len: reply.len(),
        };
        // SAFETY: the control buffer is aligned, zero-initialized and checked
        // against CMSG_SPACE. sendmsg only reads its arguments.
        let n = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = addr.as_ptr().cast_mut().cast();
            msg.msg_namelen = addr.len();
            msg.msg_iov = &mut data;
            msg.msg_iovlen = 1;
            let len = if local.is_ipv4() {
                size_of::<libc::in_pktinfo>()
            } else {
                size_of::<libc::in6_pktinfo>()
            };
            let space = libc::CMSG_SPACE(len as _) as usize;
            assert!(space <= size_of_val(&control));
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_len = libc::CMSG_LEN(len as _) as _;
            match local {
                SocketAddr::V4(local) => {
                    (*cmsg).cmsg_level = libc::IPPROTO_IP;
                    (*cmsg).cmsg_type = libc::IP_PKTINFO;
                    let mut info: libc::in_pktinfo = std::mem::zeroed();
                    info.ipi_spec_dst.s_addr = u32::from_ne_bytes(local.ip().octets());
                    libc::CMSG_DATA(cmsg)
                        .cast::<libc::in_pktinfo>()
                        .write_unaligned(info);
                }
                SocketAddr::V6(local) => {
                    (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                    (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                    let mut info: libc::in6_pktinfo = std::mem::zeroed();
                    info.ipi6_addr.s6_addr = local.ip().octets();
                    info.ipi6_ifindex = local.scope_id();
                    libc::CMSG_DATA(cmsg)
                        .cast::<libc::in6_pktinfo>()
                        .write_unaligned(info);
                }
            }
            libc::sendmsg(socket.as_raw_fd(), &msg, 0)
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}
