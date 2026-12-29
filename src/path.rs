//! Lossless file names for NFS clients and filesystem backends.
//!
//! Normal UTF-8 paths work unchanged. For other names, pass the result of
//! [`from_bytes`] to client operations. Directory entries and symbolic link
//! targets use the same representation, so they can go straight back into
//! path operations. Call [`to_bytes`] before using a returned name with
//! an OS byte-string API. Peers that enforce UTF-8 may reject raw names.
//!
//! Treat the representation as opaque. It uses a NUL marker in components
//! that cannot be represented as UTF-8. NUL is never valid in a raw name.
//! Separators and dot components are preserved. These conversions neither
//! traverse directories nor override client restrictions on parent paths.
//! They apply to paths inside an export. Server addresses and configured
//! export roots remain ordinary UTF-8 strings.
//!
//! ```
//! let path = nfs::path::from_bytes(b"/export/report-\xff")?;
//! assert_eq!(nfs::path::to_bytes(&path)?, b"/export/report-\xff");
//! assert_eq!(nfs::path::from_bytes("résumé".as_bytes())?, "résumé");
//! # Ok::<(), nfs::Error>(())
//! ```

use crate::xdr::{self, Decoder, Encoder};
use crate::{Error, Result};
use std::borrow::Cow;

/// Converts raw path bytes to a string accepted by the NFS path APIs.
///
/// # Errors
///
/// Rejects any NUL byte. No normalization is performed.
pub fn from_bytes(raw: &[u8]) -> Result<String> {
    encode_path(raw).ok_or_else(|| Error::InvalidPath(String::from_utf8_lossy(raw).into_owned()))
}

/// Recovers raw bytes from a path, directory entry or symbolic link target.
///
/// # Errors
///
/// Rejects malformed or noncanonical encodings, including attempts to
/// hide NUL, slash, dot or parent directory components in an encoded name.
pub fn to_bytes(path: &str) -> Result<Vec<u8>> {
    decode_path(path)
        .map(Cow::into_owned)
        .ok_or_else(|| Error::InvalidPath(path.to_owned()))
}

fn encode_path(raw: &[u8]) -> Option<String> {
    if raw.contains(&0) {
        return None;
    }
    if let Ok(path) = std::str::from_utf8(raw) {
        return Some(path.to_owned());
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut path = String::with_capacity(raw.len());
    for (i, part) in raw.split(|&b| b == b'/').enumerate() {
        if i != 0 {
            path.push('/');
        }
        if let Ok(name) = std::str::from_utf8(part) {
            path.push_str(name);
        } else {
            path.push('\x00');
            for &byte in part {
                path.push(HEX[(byte >> 4) as usize] as char);
                path.push(HEX[(byte & 15) as usize] as char);
            }
        }
    }
    Some(path)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_part(name: &str) -> Option<Cow<'_, [u8]>> {
    let Some(hex) = name.strip_prefix('\x00') else {
        return (!name.as_bytes().contains(&0)).then_some(Cow::Borrowed(name.as_bytes()));
    };
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut bytes = Vec::with_capacity(pairs.len());
    for &[hi, lo] in pairs {
        let byte = (digit(hi)? << 4) | digit(lo)?;
        if matches!(byte, 0 | b'/') {
            return None;
        }
        bytes.push(byte);
    }
    // Every valid UTF-8 component has exactly one spelling, including "." and "..".
    std::str::from_utf8(&bytes)
        .is_err()
        .then_some(Cow::Owned(bytes))
}

fn decode_path(path: &str) -> Option<Cow<'_, [u8]>> {
    if !path.as_bytes().contains(&0) {
        return Some(Cow::Borrowed(path.as_bytes()));
    }
    let mut bytes = Vec::with_capacity(path.len());
    for (i, part) in path.split('/').enumerate() {
        if i != 0 {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(&decode_part(part)?);
    }
    Some(Cow::Owned(bytes))
}

pub(crate) fn name_bytes(name: &str) -> Result<Cow<'_, [u8]>> {
    if !name.is_empty()
        && !name.contains('/')
        && let Some(bytes) = decode_part(name)
    {
        return Ok(bytes);
    }
    Err(Error::InvalidPath(name.to_owned()))
}

impl Decoder<'_> {
    pub(crate) fn read_name(&mut self, max: usize) -> xdr::Result<String> {
        let raw = self.read_opaque(max)?;
        if raw.is_empty() || raw.contains(&b'/') {
            return Err(xdr::Error::InvalidPath);
        }
        encode_path(raw).ok_or(xdr::Error::InvalidPath)
    }

    pub(crate) fn read_path(&mut self, max: usize) -> xdr::Result<String> {
        encode_path(self.read_opaque(max)?).ok_or(xdr::Error::InvalidPath)
    }
}

impl Encoder {
    pub(crate) fn write_name(&mut self, name: &str, max: usize) -> xdr::Result<()> {
        let raw = name_bytes(name).map_err(|_| xdr::Error::InvalidPath)?;
        self.write_opaque(&raw, max)
    }

    pub(crate) fn write_path(&mut self, path: &str, max: usize) -> xdr::Result<()> {
        let raw = decode_path(path).ok_or(xdr::Error::InvalidPath)?;
        self.write_opaque(&raw, max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_unambiguous_and_preserve_separators() -> Result<()> {
        for name in [
            "",
            "/",
            "strange://name",
            "😄",
            "\u{e000}ff",
            "%ff",
            "0xff",
            "\u{fffd}",
        ] {
            assert_eq!(from_bytes(name.as_bytes())?, name);
            assert_eq!(to_bytes(name)?, name.as_bytes());
        }
        for byte in 1..=255 {
            let raw = [b'/', b'/', b'a', byte, b'/', b'.', b'/', byte, b'/'];
            assert_eq!(to_bytes(&from_bytes(&raw)?)?, raw);
        }
        for invalid in [
            "\x00", "\x00ff0", "\x00FF", "\x00g0", "\x002e", "\x002e2e", "\x00ff2f", "\x0000ff",
            "x\x00ff",
        ] {
            assert!(to_bytes(invalid).is_err());
            assert!(name_bytes(invalid).is_err());
        }
        assert!(from_bytes(b"x\x00ff").is_err());
        Ok(())
    }

    #[test]
    fn name_codec_is_bounded_by_wire_bytes_and_never_decodes_markers_from_peers() {
        let raw = [0xff; 255];
        let name = from_bytes(&raw).unwrap();
        let mut encoder = Encoder::new();
        assert!(encoder.write_name(&name, 254).is_err());
        encoder.write_name(&name, 255).unwrap();
        let mut decoder = Decoder::new(encoder.as_slice());
        assert_eq!(decoder.read_name(255).unwrap(), name);
        decoder.finish().unwrap();
        for invalid in [b"\x00ff".as_slice(), b"a/b", b"", b"\xff/.."] {
            let mut encoder = Encoder::new();
            encoder.write_opaque(invalid, 255).unwrap();
            assert!(Decoder::new(encoder.as_slice()).read_name(255).is_err());
        }
    }
}
