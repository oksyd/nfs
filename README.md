# nfs

[![CI](https://github.com/oksyd/nfs/actions/workflows/nfs-live.yml/badge.svg?branch=main)](https://github.com/oksyd/nfs/actions/workflows/nfs-live.yml)
[![Crates.io](https://img.shields.io/crates/v/nfs.svg)](https://crates.io/crates/nfs)
[![Rustdoc](https://docs.rs/nfs/badge.svg)](https://docs.rs/nfs/)
[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Rust clients and an embeddable server for NFSv3 and NFSv4.0–4.2.
Access files directly from your application without mounting the export.

Requires Rust 1.101.0 or newer. The project is under active development
and is not yet recommended for production use.

## Install

```toml
[dependencies]
nfs = { version = "0.1", default-features = false, features = ["blocking"] }
```

[API documentation](https://docs.rs/nfs/) · [Examples](https://github.com/oksyd/nfs/tree/main/examples)
