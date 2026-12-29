//! RFC 8267 NFS data items carried outside the normal RPC payload stream.
use super::{MAX_RECORD_SIZE, MAX_SEGMENTS};
use crate::rdma::{RemoteMemory, Segment};
use crate::v4::protocol::{OpCode, OperationResult};
use crate::xdr::{Decode, Decoder, Encoder};
use crate::{Error, Result};
use std::ops::Range;

pub(super) fn invalid() -> Error {
    Error::Protocol("invalid RPC-over-RDMA chunks".into())
}
pub(super) type Chunk = Vec<Segment>;

pub(super) fn segments(d: &mut Decoder<'_>, limit: &mut usize) -> Result<Chunk> {
    let count = d.read_u32()? as usize;
    *limit = limit.checked_sub(count).ok_or_else(invalid)?;
    (0..count).map(|_| Segment::get(d)).collect()
}

pub(super) fn fits(segments: &[Segment], data: &[u8]) -> bool {
    segments.iter().map(|s| u64::from(s.length)).sum::<u64>() >= data.len() as u64
}
pub(super) fn write(
    e: &mut Encoder,
    segments: &[Segment],
    mut bytes: &[u8],
    memory: &mut impl RemoteMemory,
) -> Result<()> {
    e.write_u32(segments.len() as u32);
    for mut segment in segments.iter().copied() {
        let n = bytes.len().min(segment.length as usize);
        segment.length = n as u32;
        if n != 0 {
            memory.write(segment, &bytes[..n])?;
        }
        segment.put(e);
        bytes = &bytes[n..];
    }
    if !bytes.is_empty() {
        return Err(invalid());
    }
    Ok(())
}

pub(super) struct Read {
    pub position: usize,
    pub segments: Chunk,
    pub length: usize,
}
pub(super) fn read_list(d: &mut Decoder<'_>) -> Result<Vec<Read>> {
    let mut reads: Vec<Read> = Vec::new();
    let mut total = 0usize;
    let mut count = 0;
    while d.read_bool()? {
        let position = d.read_u32()? as usize;
        let segment = Segment::get(d)?;
        count += 1;
        total = total
            .checked_add(segment.length as usize)
            .ok_or_else(invalid)?;
        if !position.is_multiple_of(4)
            || position > MAX_RECORD_SIZE
            || count > MAX_SEGMENTS
            || total > MAX_RECORD_SIZE
        {
            return Err(invalid());
        }
        if let Some(last) = reads.last_mut()
            && last.position == position
        {
            last.length += segment.length as usize;
            last.segments.push(segment);
        } else {
            reads.push(Read {
                position,
                length: segment.length as usize,
                segments: vec![segment],
            });
        }
    }
    reads.sort_unstable_by_key(|r| r.position);
    if reads.windows(2).any(|w| w[0].position == w[1].position) {
        return Err(invalid());
    }
    Ok(reads)
}
impl Read {
    fn fetch(&self, memory: &mut impl RemoteMemory, out: &mut Vec<u8>) -> Result<()> {
        for &s in &self.segments {
            let data = memory.read(s)?;
            if data.len() != s.length as usize {
                return Err(Error::Protocol("incomplete RDMA Read".into()));
            }
            out.extend_from_slice(&data);
        }
        Ok(())
    }
}
/// Construct the call in linear time, validating every insert position
/// against the final XDR stream before dispatching any operation.
pub(super) fn restore(
    reads: &[Read],
    inline: &[u8],
    memory: &mut impl RemoteMemory,
) -> Result<Option<Vec<u8>>> {
    let mut base = Vec::new();
    let (mut reduced, parts) = if let [first, rest @ ..] = reads
        && first.position == 0
    {
        first.fetch(memory, &mut base)?;
        (base.as_slice(), rest)
    } else {
        (inline, reads)
    };
    let length = parts
        .iter()
        .fold(reduced.len(), |n, r| n + r.length.next_multiple_of(4));
    if !(8..=MAX_RECORD_SIZE).contains(&length) || !length.is_multiple_of(4) {
        return Ok(None);
    }
    let mut full = Vec::with_capacity(length);
    for part in parts {
        let Some(skip) = part.position.checked_sub(full.len()) else {
            return Ok(None);
        };
        if skip < 4 || skip > reduced.len() {
            return Ok(None);
        }
        let (head, tail) = reduced.split_at(skip);
        let len = u32::from_be_bytes(head[skip - 4..].try_into().unwrap()) as usize;
        if len > part.length || (len != part.length && len.next_multiple_of(4) != part.length) {
            return Ok(None);
        }
        full.extend_from_slice(head);
        part.fetch(memory, &mut full)?;
        full.resize(full.len().next_multiple_of(4), 0);
        reduced = tail;
    }
    full.extend_from_slice(reduced);
    Ok(Some(full))
}

/// Classify a cleartext RPC call. Never reduce integrity-protected or
/// encrypted argument or result streams.
pub(super) fn classify(record: &[u8], reads: &[Read]) -> Result<(u32, u32)> {
    let mut d = Decoder::new(record);
    d.read_fixed_opaque(12)?;
    if d.read_u32()? != 100003 {
        return Err(invalid());
    }
    let vers = d.read_u32()?;
    let proc = d.read_u32()?;
    let flavor = d.read_u32()?;
    let cred = d.read_opaque(400)?;
    match flavor {
        0 | 1 => {}
        6 if cred.get(4..8) == Some(&[0, 0, 0, 0]) && cred.get(12..16) == Some(&[0, 0, 0, 1]) => {}
        _ => return Err(invalid()),
    }
    d.read_u32()?;
    d.read_opaque(400)?;
    if reads.iter().any(|part| part.position != 0) {
        let positions = match (vers, proc) {
            (2, 8) => vec![d.position() + 32 + 12 + 4],
            (2, 13) => {
                d.read_fixed_opaque(32)?;
                d.read_opaque(255)?;
                vec![d.position() + 4]
            }
            (3, 7) => {
                d.read_opaque(64)?;
                vec![d.position() + 16 + 4]
            }
            (3, 10) => {
                d.read_opaque(64)?;
                d.read_opaque(255)?;
                super::super::v3::set_attributes(&mut d)?;
                vec![d.position() + 4]
            }
            (4, 1) => {
                super::super::v4::rdma_positions(&mut d, MAX_RECORD_SIZE).map_err(|_| invalid())?
            }
            _ => return Err(invalid()),
        };
        if reads
            .iter()
            .any(|r| r.position != 0 && !positions.contains(&r.position))
        {
            return Err(invalid());
        }
    }
    Ok((vers, proc))
}

/// Return the exact opaque data ranges. XDR length words stay inline.
fn fields((version, procedure): (u32, u32), reply: &[u8]) -> Result<Vec<Range<usize>>> {
    let mut d = Decoder::new(reply);
    d.read_fixed_opaque(8)?;
    if d.read_u32()? != 0 {
        return Ok(Vec::new());
    }
    d.read_u32()?;
    d.read_opaque(400)?;
    if d.read_u32()? != 0 {
        return Ok(Vec::new());
    }
    let mut fields = Vec::new();
    match (version, procedure) {
        (2 | 3, 5 | 6) => {
            if d.read_u32()? != 0 {
                return Ok(fields);
            }
            if version == 3 {
                if d.read_bool()? {
                    d.read_fixed_opaque(84)?;
                }
                if procedure == 6 {
                    d.read_fixed_opaque(8)?;
                }
            } else if procedure == 6 {
                d.read_fixed_opaque(68)?;
            }
            let start = d.position() + 4;
            let len = d.read_opaque(MAX_RECORD_SIZE)?.len();
            fields.push(start..start + len);
            d.finish()?;
        }
        (4, 1) => {
            d.read_u32()?;
            d.read_opaque(1024)?;
            let count = d.read_u32()?;
            if count > 64 {
                return Err(invalid());
            }
            for _ in 0..count {
                let start = d.position();
                let op = OperationResult::decode(&mut d)?;
                let data = match op.op_code() {
                    OpCode::Read => start + 16,
                    OpCode::ReadLink => start + 12,
                    _ => continue,
                };
                if !op.status().is_ok() {
                    fields.push(start..start);
                    continue;
                }
                let len = u32::from_be_bytes(
                    reply
                        .get(data - 4..data)
                        .ok_or_else(invalid)?
                        .try_into()
                        .unwrap(),
                ) as usize;
                if data.checked_add(len).is_none_or(|end| end > d.position()) {
                    return Err(invalid());
                }
                fields.push(data..data + len);
            }
            d.finish()?;
        }
        _ => {}
    }
    Ok(fields)
}

pub(super) fn reduce<'a>(
    route: (u32, u32),
    reply: &'a [u8],
    chunks: &[Chunk],
) -> Result<(Vec<u8>, Vec<&'a [u8]>)> {
    let mut inline = Vec::new();
    let mut payloads = vec![&[][..]; chunks.len()];
    let mut pos = 0;
    for ((range, chunk), payload) in fields(route, reply)?
        .into_iter()
        .zip(chunks)
        .zip(&mut payloads)
    {
        if chunk.is_empty() || range.is_empty() {
            continue;
        }
        *payload = &reply[range.clone()];
        if !fits(chunk, payload) {
            return Err(invalid());
        }
        inline.extend_from_slice(&reply[pos..range.start]);
        pos = range.end.next_multiple_of(4);
    }
    inline.extend_from_slice(&reply[pos..]);
    Ok((inline, payloads))
}
