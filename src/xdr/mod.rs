//! XDR encoding and decoding primitives for ONC RPC, NFSv3 and NFSv4.
//!
//! Use [`to_bytes`] and [`from_bytes`] for a complete value. For a sequence
//! of fields, use an [`Encoder`] and a [`Decoder`]. Call [`Decoder::finish`]
//! after the last field to detect unexpected trailing data.
//!
//! ```
//! # #[cfg(feature = "protocol")]
//! # {
//! use nfs::xdr::{Decoder, Encoder};
//!
//! let mut out = Encoder::new();
//! out.write_u32(3);
//! out.write_string("nfs", 16)?;
//! let mut input = Decoder::new(out.as_slice());
//! assert_eq!(input.read_u32()?, 3);
//! assert_eq!(input.read_string(16)?, "nfs");
//! input.finish()?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![cfg_attr(not(feature = "protocol"), allow(dead_code))]

mod decode;
mod encode;
mod error;

#[cfg(any(
    feature = "protocol",
    all(test, feature = "server", feature = "kerberos", target_os = "linux")
))]
pub use decode::from_bytes;
pub use decode::{Decode, Decoder};
pub use encode::{Encode, Encoder, to_bytes};
pub use error::{Error, Result};

pub(crate) fn padding_len(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

pub(crate) fn checked_u32_len(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| Error::LengthOutOfRange { len })
}
