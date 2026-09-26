//! Real TCP peers validate minor-zero requests including owner sequencing.
use super::proto::*;
use crate::xdr::{Decoder, Encode, Encoder, to_bytes};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub(super) struct Peer {
    pub addr: SocketAddr,
    worker: JoinHandle<()>,
}
impl Peer {
    pub fn start(connections: Vec<Vec<Step>>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || {
            let mut workers = Vec::new();
            for steps in connections {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "missing minor-zero connection"
                            );
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(err) => panic!("{err}"),
                    }
                };
                workers.push(thread::spawn(move || serve(stream, steps)));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self { addr, worker }
    }
    pub fn finish(self) {
        self.worker.join().unwrap();
    }
}

pub(super) struct Step {
    pub operations: Vec<Operation>,
    pub minor: u32,
    pub status: Status,
    pub client_id: u64,
    pub confirm: bool,
    pub open_state: StateId,
}
impl Step {
    pub fn ok(operations: Vec<Operation>) -> Self {
        Self {
            operations,
            minor: 0,
            status: Status::Ok,
            client_id: 1,
            confirm: false,
            open_state: state(1),
        }
    }
    pub fn open(operations: Vec<Operation>, confirm: bool, open_state: StateId) -> Self {
        Self {
            confirm,
            open_state,
            ..Self::ok(operations)
        }
    }
}
fn serve(mut stream: TcpStream, steps: Vec<Step>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for step in steps {
        let mut header = [0; 4];
        stream.read_exact(&mut header).unwrap();
        let marker = u32::from_be_bytes(header);
        assert_ne!(marker & 0x80000000, 0);
        let mut record = vec![0; (marker & 0x7fffffff) as usize];
        stream.read_exact(&mut record).unwrap();
        let mut d = Decoder::new(&record);
        let xid = d.read_u32().unwrap();
        for expected in [0, 2, NFS4_PROGRAM, NFS4_VERSION, 1] {
            assert_eq!(d.read_u32().unwrap(), expected);
        }
        for _ in 0..2 {
            d.read_u32().unwrap();
            d.read_opaque(400).unwrap();
        }
        let start = d.position();
        let tag = d.read_string(1024).unwrap();
        assert_eq!(
            &record[start..],
            to_bytes(&CompoundArgs {
                tag: tag.clone(),
                minor_version: step.minor,
                operations: step.operations.clone()
            })
            .unwrap(),
            "unexpected minor-zero RPC {tag}"
        );
        let mut e = Encoder::new();
        for value in [xid, 1, 0, 0, 0, 0] {
            e.write_u32(value);
        }
        e.write_u32(step.status.as_u32());
        e.write_string(&tag, 1024).unwrap();
        if step.status == Status::MinorVersionMismatch {
            e.write_u32(0);
        } else {
            e.write_u32(step.operations.len() as u32);
            for (i, op) in step.operations.iter().enumerate() {
                let status = if i + 1 == step.operations.len() {
                    step.status
                } else {
                    Status::Ok
                };
                e.write_u32(op.op_code().as_u32());
                e.write_u32(status.as_u32());
                if !status.is_ok() {
                    continue;
                }
                match op {
                    Operation::SetClientId(_) => {
                        e.write_u64(step.client_id);
                        e.write_fixed_opaque(&[9; 8]);
                    }
                    Operation::Open(_) => {
                        step.open_state.encode(&mut e).unwrap();
                        e.write_bool(false);
                        e.write_u64(0);
                        e.write_u64(0);
                        e.write_u32(if step.confirm {
                            OPEN4_RESULT_CONFIRM
                        } else {
                            0
                        });
                        e.write_u32(0);
                        e.write_u32(0);
                    }
                    Operation::GetFh => fh().encode(&mut e).unwrap(),
                    Operation::OpenConfirm { stateid, .. } => StateId {
                        seqid: stateid.seqid + 1,
                        ..*stateid
                    }
                    .encode(&mut e)
                    .unwrap(),
                    Operation::Close { stateid, .. } => stateid.encode(&mut e).unwrap(),
                    Operation::Lock(_) | Operation::LockUnlock(_) => {
                        state(8).encode(&mut e).unwrap()
                    }
                    Operation::Read { .. } => {
                        e.write_bool(true);
                        e.write_opaque(b"data", NFS4_MAX_IO).unwrap();
                    }
                    _ => {}
                }
            }
        }
        let response = e.into_bytes();
        stream
            .write_all(&(0x80000000 | response.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    }
    assert_eq!(
        stream.read(&mut [0]).unwrap(),
        0,
        "unexpected extra RPC (SEQUENCE or DESTROY_SESSION on v4.0?)"
    );
}
pub(super) fn state(byte: u8) -> StateId {
    StateId {
        seqid: 1,
        other: [byte; 12],
    }
}
pub(super) fn fh() -> FileHandle {
    FileHandle::new(vec![3]).unwrap()
}
pub(super) fn connect(client_id: u64) -> Vec<Step> {
    vec![
        Step {
            client_id,
            ..Step::ok(vec![Operation::SetClientId(SetClientIdArgs {
                client: ClientOwner {
                    verifier: [7; 8],
                    owner_id: b"v40-client".to_vec(),
                },
                callback: CallbackClient {
                    program: 0,
                    location: NetAddr {
                        netid: "tcp".into(),
                        addr: "0.0.0.0.0.0".into(),
                    },
                },
                callback_ident: 0,
            })])
        },
        Step::ok(vec![Operation::SetClientIdConfirm(
            SetClientIdConfirmArgs {
                client_id,
                verifier: [9; 8],
            },
        )]),
    ]
}
pub(super) fn open(seqid: u32, owner: &[u8], path: &str) -> Vec<Operation> {
    vec![
        Operation::PutRootFh,
        Operation::Open(OpenArgs {
            seqid,
            share_access: OPEN4_SHARE_ACCESS_READ,
            share_deny: OPEN4_SHARE_DENY_NONE,
            owner: OpenOwner {
                client_id: 1,
                owner: owner.to_vec(),
            },
            openhow: OpenHow::NoCreate,
            claim: OpenClaim::Null(path.into()),
        }),
        Operation::GetFh,
    ]
}
pub(super) fn close(seqid: u32, stateid: StateId) -> Step {
    Step::ok(vec![
        Operation::PutFh(fh()),
        Operation::Close { seqid, stateid },
    ])
}
pub(super) fn mismatch(minor: u32) -> Vec<Step> {
    vec![Step {
        minor,
        status: Status::MinorVersionMismatch,
        ..Step::ok(vec![Operation::ExchangeId(ExchangeIdArgs {
            client_owner: ClientOwner {
                verifier: [7; 8],
                owner_id: b"v40-client".to_vec(),
            },
            flags: EXCHGID4_FLAG_USE_NON_PNFS,
        })])
    }]
}
