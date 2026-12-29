//! Strict RFC 9289 endpoint. Keep one owner of the encrypted stream so the
//! plaintext callback registry never gets a cloned descriptor for it.
use super::*;
use crate::tls::{AUTH_TLS, START, ServerConfig};

struct Timed<'a> {
    socket: TcpStream,
    control: &'a Control,
    deadline: Instant,
}
impl Read for Timed<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            self.socket
                .set_read_timeout(Some(remaining_time(self.deadline, self.control)?))?;
            match self.socket.read(out) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                other => return other,
            }
        }
    }
}
impl Write for Timed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        write_all_until(&mut self.socket, bytes, self.deadline, self.control)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

fn read_record(reader: &mut impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut record = Vec::new();
    for _ in 0..128 {
        let mut marker = [0; 4];
        reader.read_exact(&mut marker)?;
        let marker = u32::from_be_bytes(marker);
        let size = (marker & 0x7fff_ffff) as usize;
        let last = marker >> 31 != 0;
        if (size == 0 && (!last || record.is_empty())) || size > limit.saturating_sub(record.len())
        {
            return Err(Error::Protocol("invalid RPC-with-TLS record length".into()));
        }
        let start = record.len();
        record.resize(start + size, 0);
        reader.read_exact(&mut record[start..])?;
        if last {
            return Ok(record);
        }
    }
    Err(Error::Protocol("too many RPC fragments".into()))
}
fn write_record(writer: &mut impl Write, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_RECORD_SIZE {
        return Err(Error::RpcRecordTooLarge {
            len: bytes.len(),
            max: MAX_RECORD_SIZE,
        });
    }
    writer.write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())?;
    writer.write_all(bytes)?;
    writer.flush()?;
    Ok(())
}
pub(super) fn serve(
    socket: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    discovery_only: bool,
    shared: &Shared,
    control: &Control,
    config: &ServerConfig,
) -> Result<()> {
    let timeout = shared.options.request_timeout;
    let mut clear = Timed {
        socket,
        control,
        deadline: Instant::now() + timeout,
    };
    let record = read_record(&mut clear, 1024)?;
    if !shared.admit(peer.ip(), control) {
        return Ok(());
    }
    shared.check_failover()?;
    let mut d = crate::xdr::Decoder::new(&record);
    let xid = d.read_u32()?;
    let call = d.read_u32()?;
    let version = d.read_u32()?;
    let program = d.read_u32()?;
    let program_version = d.read_u32()?;
    let procedure = d.read_u32()?;
    let flavor = d.read_u32()?;
    if call != 0
        || version != 2
        || flavor != AUTH_TLS
        || procedure != 0
        || record != crate::tls::probe(xid, program, program_version)
    {
        return write_record(
            &mut clear,
            &rpc::denied(xid, 1, &[if flavor == AUTH_TLS { 1 } else { 5 }]),
        );
    }
    let status = if discovery_only && program != 100000 {
        1
    } else {
        0
    };
    write_record(
        &mut clear,
        &rpc::accepted_with_verifier(xid, status, 0, START, &[]),
    )?;
    let mut conn = rustls::ServerConnection::new(config.0.clone()).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut clear)?;
    }
    crate::tls::check(&conn)?;
    let mut secure = rustls::StreamOwned::new(conn, clear);
    loop {
        secure.sock.deadline = Instant::now() + timeout;
        let record = read_record(&mut secure, MAX_RECORD_SIZE)?;
        if !shared.admit(peer.ip(), control) {
            return Ok(());
        }
        shared.check_failover()?;
        let (reply, duplicate) = shared
            .replay
            .call(shared, peer, local, discovery_only, &record);
        shared.account(peer, &record, &reply, duplicate, false);
        if !reply.is_empty() {
            secure.sock.deadline = Instant::now() + timeout;
            write_record(&mut secure, &reply)?;
        }
    }
}
