//! Exercises actual Kerberos callback traffic inside docker/kerberos.
use super::*;
use crate::rpcsec_gss::{GssConfig, GssNegotiation, GssSession};
use crate::server::{LocalFileSystem, Server};
use crate::v4::proto as p;
use crate::xdr::Decode;
use std::io::{Read, Write};
use std::net::TcpStream;

fn send(stream: &mut TcpStream, bytes: &[u8]) {
    stream
        .write_all(&(0x8000_0000 | bytes.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(bytes).unwrap();
}
fn receive(stream: &mut TcpStream) -> Vec<u8> {
    let mut marker = [0; 4];
    stream.read_exact(&mut marker).unwrap();
    let len = u32::from_be_bytes(marker);
    assert_ne!(len & 0x8000_0000, 0);
    let mut bytes = vec![0; (len & 0x7fff_ffff) as usize];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}
fn establish(socket: &mut TcpStream) -> GssSession {
    establish_with(socket, GssService::Privacy)
}
fn establish_with(socket: &mut TcpStream, service: GssService) -> GssSession {
    let config = GssConfig::kerberos("nfs@nfs-kerberos.test", service).unwrap();
    let mut negotiation = GssNegotiation::new(&config, 100003, 4).unwrap();
    loop {
        send(socket, &negotiation.request(1).unwrap());
        if negotiation.accept(1, &receive(socket)).unwrap() {
            break;
        }
    }
    negotiation.finish()
}
fn compound(
    socket: &mut TcpStream,
    session: &mut GssSession,
    xid: u32,
    operations: Vec<p::Operation>,
) -> p::CompoundResponse {
    let args = p::CompoundArgs {
        tag: "callback".into(),
        minor_version: 1,
        operations,
    };
    send(socket, &session.encode(xid, 1, &args).unwrap());
    crate::xdr::from_bytes(&session.decode(xid, &receive(socket)).unwrap()).unwrap()
}

fn sys_compound(
    socket: &mut TcpStream,
    xid: u32,
    operations: Vec<p::Operation>,
) -> p::CompoundResponse {
    let args = p::CompoundArgs {
        tag: "callback".into(),
        minor_version: 1,
        operations,
    };
    let auth = crate::rpc::Auth::Sys(crate::rpc::AuthSys::new("localhost", 0, 0, vec![]));
    send(
        socket,
        &crate::rpc::encode_call(xid, 100003, 4, 1, &auth, &args).unwrap(),
    );
    crate::xdr::from_bytes(&crate::rpc::decode_reply(xid, &receive(socket)).unwrap()).unwrap()
}

fn confirm_recall(
    socket: &mut TcpStream,
    session: &mut GssSession,
    service: GssService,
    session_id: [u8; 16],
    state: p::StateId,
    corrupt: bool,
) {
    let (_, gss) = session.callback_test_context();
    let call = receive(socket);
    let mut d = Decoder::new(&call);
    let xid = d.read_u32().unwrap();
    for value in [0, 2, 0x4000_0022, 1, 1, RPCSEC_GSS] {
        assert_eq!(d.read_u32().unwrap(), value);
    }
    let credential = Credential::decode(d.read_opaque(400).unwrap()).unwrap();
    assert_eq!(credential.handle, b"new-client-handle");
    assert_eq!(credential.service, service);
    assert_eq!(credential.sequence, 1);
    assert_eq!(credential.control, 0);
    let header = &call[..d.position()];
    assert_eq!(d.read_u32().unwrap(), RPCSEC_GSS);
    gss.verify_mic(header, d.read_opaque(400).unwrap()).unwrap();
    let body = unprotect(gss, service, credential.sequence, &call[d.position()..]).unwrap();
    let mut d = Decoder::new(&body);
    let tag = d.read_opaque(1024).unwrap();
    for value in [1, 0, 2, 11] {
        assert_eq!(d.read_u32().unwrap(), value);
    }
    assert_eq!(d.read_fixed_opaque(16).unwrap(), session_id);
    for value in [1, 0, 0, 0, 0, 4] {
        assert_eq!(d.read_u32().unwrap(), value);
    }
    assert_eq!(p::StateId::decode(&mut d).unwrap(), state);
    assert!(!d.read_bool().unwrap());
    assert!(!d.read_opaque(128).unwrap().is_empty());
    d.finish().unwrap();

    let mut e = Encoder::new();
    e.write_u32(0);
    e.write_opaque(tag, 1024).unwrap();
    for value in [2, 11, 0] {
        e.write_u32(value);
    }
    e.write_fixed_opaque(&session_id);
    for value in [1, 0, 0, 0, 4, 0] {
        e.write_u32(value);
    }
    let mut mic = gss.get_mic(&credential.sequence.to_be_bytes()).unwrap();
    if corrupt {
        mic[0] ^= 1;
    }
    let body = protect(gss, service, credential.sequence, e.as_slice()).unwrap();
    send(
        socket,
        &rpc::accepted_with_verifier(xid, 0, RPCSEC_GSS, &mic, &body),
    );
}

#[test]
#[ignore = "requires the disposable docker Kerberos realm"]
fn kerberos_authenticated_directory_recall_and_context_rotation() {
    use p::{CallbackSecParms, Operation as Op, OperationResult as Res, Status};
    let root = std::env::temp_dir().join(format!("nfs-gss-callback-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    for (index, service) in [
        GssService::None,
        GssService::Integrity,
        GssService::Privacy,
        GssService::Privacy,
    ]
    .into_iter()
    .enumerate()
    {
        let config = GssServerConfig::kerberos(
            "nfs@nfs-kerberos.test",
            Some(std::path::Path::new("/etc/krb5.keytab")),
            |principal: &str| {
                assert_eq!(principal, "root@NFS.TEST");
                Ok(Credentials {
                    uid: 0,
                    gid: 0,
                    groups: vec![],
                })
            },
        )
        .unwrap();
        let server = Server::builder(LocalFileSystem::new(&root).unwrap())
            .root_squash(false)
            .delegations(true)
            .rpcsec_gss(config.require_gss(false))
            .bind("127.0.0.1:0")
            .unwrap();
        let mut socket = TcpStream::connect(server.local_addr()).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut session = establish(&mut socket);
        let handle = session.callback_test_context().0.to_vec();
        let exchange = compound(
            &mut socket,
            &mut session,
            2,
            vec![Op::ExchangeId(p::ExchangeIdArgs {
                client_owner: p::ClientOwner {
                    verifier: [4; 8],
                    owner_id: b"protected-callback".to_vec(),
                },
                flags: 0,
            })],
        );
        let Res::ExchangeId {
            result: Some(exchange),
            ..
        } = &exchange.results[0]
        else {
            panic!("{exchange:?}")
        };
        let params = |fore: &[u8], back: &[u8]| {
            vec![
                CallbackSecParms::AuthNone,
                CallbackSecParms::RpcSecGss {
                    service: p::RpcGssService::from_u32(service as u32),
                    handle_from_server: fore.to_vec(),
                    handle_from_client: back.to_vec(),
                },
            ]
        };
        let create = |fore: &[u8]| {
            Op::CreateSession(p::CreateSessionArgs {
                client_id: exchange.client_id,
                sequence_id: exchange.sequence_id,
                flags: 2,
                fore_channel_attrs: p::ChannelAttrs::fore_channel_default(),
                back_channel_attrs: p::ChannelAttrs::back_channel_disabled(),
                callback_program: 0x4000_0011,
                callback_sec_parms: params(fore, b"old-client-handle"),
            })
        };
        let unknown = compound(&mut socket, &mut session, 3, vec![create(b"invalid")]);
        assert_eq!(unknown.status, Status::NoEnt);
        let reply = compound(&mut socket, &mut session, 4, vec![create(&handle)]);
        let Res::CreateSession {
            result: Some(created),
            ..
        } = &reply.results[0]
        else {
            panic!("{reply:?}")
        };
        assert_eq!(created.flags & 2, 2);
        let session_id = created.session_id;
        if index == 0 {
            // The AUTH_SYS account has exactly the same UID and groups.
            let reply = sys_compound(&mut socket, 510, vec![Op::DestroySession(session_id)]);
            assert_eq!(reply.status, Status::WrongCred);
            let reply = sys_compound(&mut socket, 511, vec![create(&handle)]);
            assert_eq!(reply.status, Status::WrongCred);
        }
        let sequence = |sequence_id| {
            Op::Sequence(p::SequenceArgs {
                session_id,
                sequence_id,
                slot_id: 0,
                highest_slot_id: 0,
                cache_this: true,
            })
        };
        let delay = p::NfsTime {
            seconds: 0,
            nseconds: 0,
        };
        let mut replacement = establish(&mut socket);
        let replacement_handle = replacement.callback_test_context().0.to_vec();
        let reply = compound(
            &mut socket,
            &mut session,
            5,
            vec![
                sequence(1),
                Op::BackchannelCtl(p::BackchannelCtlArgs {
                    callback_program: 0x4000_0022,
                    callback_sec_parms: params(&replacement_handle, b"new-client-handle"),
                }),
                Op::PutRootFh,
                Op::Lookup("export".into()),
                Op::GetDirDelegation(p::GetDirDelegationArgs {
                    signal_deleg_avail: false,
                    notification_types: p::Bitmap::empty(),
                    child_attr_delay: delay,
                    dir_attr_delay: delay,
                    child_attributes: p::Bitmap::empty(),
                    dir_attributes: p::Bitmap::empty(),
                }),
            ],
        );
        let Some(Res::GetDirDelegation {
            result: Some(p::GetDirDelegationResult::Granted { stateid, .. }),
            ..
        }) = reply.results.last()
        else {
            panic!("{reply:?}")
        };
        let corrupt = index == 3;
        assert!(!crate::server::v4::can_reload(&server.shared, |_| true));
        confirm_recall(
            &mut socket,
            &mut replacement,
            service,
            session_id,
            *stateid,
            corrupt,
        );
        let result = compound(
            &mut socket,
            &mut session,
            6,
            vec![
                sequence(2),
                Op::PutRootFh,
                Op::Lookup("export".into()),
                Op::DelegReturn(*stateid),
            ],
        );
        assert_eq!(result.status, Status::Ok);
        assert!(crate::server::v4::can_reload(&server.shared, |_| true));
        // The same identity must not replay a privacy-protected response
        // over an integrity-only context, even on the same TCP connection.
        if index == 0 {
            let plain = sys_compound(
                &mut socket,
                599,
                vec![
                    sequence(2),
                    Op::PutRootFh,
                    Op::Lookup("export".into()),
                    Op::DelegReturn(*stateid),
                ],
            );
            assert_eq!(plain.status, Status::SeqFalseRetry);
            let mut weaker = establish_with(&mut socket, GssService::Integrity);
            let result = compound(
                &mut socket,
                &mut weaker,
                600,
                vec![
                    sequence(2),
                    Op::PutRootFh,
                    Op::Lookup("export".into()),
                    Op::DelegReturn(*stateid),
                ],
            );
            assert_eq!(result.status, Status::SeqFalseRetry);
            send(&mut socket, &weaker.destroy(601).unwrap());
            weaker.decode_destroy(601, &receive(&mut socket)).unwrap();
        }
        // Reply verification runs in the callback worker. A forechannel
        // request can arrive before that worker has marked a bad verifier.
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut sequence_id = 3;
        loop {
            let result = compound(
                &mut socket,
                &mut session,
                7 + sequence_id,
                vec![sequence(sequence_id)],
            );
            sequence_id += 1;
            let Res::Sequence {
                result: Some(status),
                ..
            } = &result.results[0]
            else {
                panic!("{result:?}")
            };
            let down = status.status_flags & p::SEQ4_STATUS_CB_PATH_DOWN_SESSION != 0;
            if !corrupt || down {
                assert_eq!(down, corrupt);
                break;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        for session in [&mut replacement, &mut session] {
            send(&mut socket, &session.destroy(8).unwrap());
            session.decode_destroy(8, &receive(&mut socket)).unwrap();
        }
        let mut refreshed = establish(&mut socket);
        let result = compound(
            &mut socket,
            &mut refreshed,
            9,
            vec![
                sequence(sequence_id),
                Op::BackchannelCtl(p::BackchannelCtlArgs {
                    callback_program: 0x4000_0022,
                    callback_sec_parms: vec![p::CallbackSecParms::AuthNone],
                }),
            ],
        );
        assert_eq!(result.status, Status::WrongCred);
        let Res::Sequence {
            result: Some(status),
            ..
        } = &result.results[0]
        else {
            panic!("{result:?}")
        };
        assert_ne!(
            status.status_flags & p::SEQ4_STATUS_CB_GSS_CONTEXTS_EXPIRED,
            0
        );
        server.shutdown().unwrap();
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires the disposable docker Kerberos realm and a service-principal credential cache"]
fn direct_v40_cb_null_authenticates_as_the_service_principal() {
    // Isolate the service-principal credential cache from all other tests.
    if std::env::var_os("NFS_TEST_DIRECT_GSS_CHILD").is_none() {
        let path = std::env::temp_dir().join(format!("nfs-direct-{}.ccache", std::process::id()));
        let cache = format!("FILE:{}", path.display());
        let ok = std::process::Command::new("kinit")
            .args([
                "-c",
                &cache,
                "-kt",
                "/etc/krb5.keytab",
                "nfs/nfs-kerberos.test@NFS.TEST",
            ])
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "direct_v40_cb_null_authenticates_as_the_service_principal",
            ])
            .env("NFS_TEST_DIRECT_GSS_CHILD", "1")
            .env("KRB5CCNAME", cache)
            .status()
            .unwrap();
        let _ = std::fs::remove_file(path);
        assert!(status.success());
        return;
    }

    use p::Operation as Op;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = GssServerConfig::kerberos(
        "nfs@nfs-kerberos.test",
        Some(std::path::Path::new("/etc/krb5.keytab")),
        |principal: &str| {
            assert_eq!(principal, "nfs/nfs-kerberos.test@NFS.TEST");
            Ok(Credentials {
                uid: 0,
                gid: 0,
                groups: vec![],
            })
        },
    )
    .unwrap();
    let callback = SecurityState::new(config.clone());
    let config = config.direct_callback(
        "nfs/nfs-kerberos.test@NFS.TEST",
        listener.local_addr().unwrap().ip(),
        GssConfig::kerberos("nfs@nfs-kerberos.test", GssService::Privacy).unwrap(),
    );
    let root = std::env::temp_dir().join(format!("nfs-gss-v40-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let server = Server::builder(LocalFileSystem::new(&root).unwrap())
        .root_squash(false)
        .delegations(true)
        .rpcsec_gss(config)
        .bind("127.0.0.1:0")
        .unwrap();
    let mut socket = TcpStream::connect(server.local_addr()).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let mut session = establish(&mut socket);
    let mut call = |xid, op| {
        let args = p::CompoundArgs {
            tag: "direct".into(),
            minor_version: 0,
            operations: vec![op],
        };
        send(&mut socket, &session.encode(xid, 1, &args).unwrap());
        let response: p::CompoundResponse =
            crate::xdr::from_bytes(&session.decode(xid, &receive(&mut socket)).unwrap()).unwrap();
        assert_eq!(response.status, p::Status::Ok);
        response
    };
    let reply = call(
        2,
        Op::SetClientId(p::SetClientIdArgs {
            client: p::ClientOwner {
                verifier: [7; 8],
                owner_id: b"direct-client".to_vec(),
            },
            callback: p::CallbackClient {
                program: 0x4000_0009,
                location: p::NetAddr {
                    netid: "tcp".into(),
                    addr: format!("127.0.0.1.{}.{}", port >> 8, port & 255),
                },
            },
            callback_ident: 9,
        }),
    );
    let p::OperationResult::SetClientId {
        result: Some(set), ..
    } = &reply.results[0]
    else {
        panic!("{reply:?}")
    };
    call(
        3,
        Op::SetClientIdConfirm(p::SetClientIdConfirmArgs {
            client_id: set.client_id,
            verifier: set.verifier,
        }),
    );
    listener.set_nonblocking(true).unwrap();
    let start = Instant::now();
    let (mut stream, peer) = loop {
        if let Ok(pair) = listener.accept() {
            break pair;
        }
        assert!(start.elapsed() < Duration::from_secs(3));
        std::thread::sleep(Duration::from_millis(5));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    let mut received = false;
    loop {
        let record = receive(&mut stream);
        let mut d = Decoder::new(&record);
        let xid = d.read_u32().unwrap();
        for value in [0, 2, 0x4000_0009, 1, 0, RPCSEC_GSS] {
            assert_eq!(d.read_u32().unwrap(), value);
        }
        let credential = d.read_opaque(400).unwrap();
        let signed_header = &record[..d.position()];
        let call = Call {
            peer,
            xid,
            program: 0x4000_0009,
            version: 1,
            procedure: 0,
            credential,
            signed_header,
            verifier_flavor: d.read_u32().unwrap(),
            verifier: d.read_opaque(400).unwrap(),
            args: &record[d.position()..],
        };
        let cred = Credential::decode(credential).unwrap();
        assert_eq!(cred.service, GssService::Privacy);
        if matches!(cred.control, 1 | 2) {
            send(&mut stream, &callback.establish(&call, &cred));
            continue;
        }
        let entry = callback
            .contexts
            .lock()
            .unwrap()
            .get(cred.handle)
            .unwrap()
            .clone();
        let mut context = entry.lock().unwrap();
        context
            .gss
            .verify_mic(signed_header, call.verifier)
            .unwrap();
        if cred.control == 0 {
            assert!(!received);
            assert!(
                unprotect(context.gss.as_mut(), cred.service, cred.sequence, call.args)
                    .unwrap()
                    .is_empty()
            );
            received = true;
        } else {
            assert_eq!(cred.control, 3);
            assert!(received);
        }
        send(
            &mut stream,
            &response(context.gss.as_mut(), &call, &cred, 0, &[]),
        );
        if cred.control == 3 {
            break;
        }
    }
    server.shutdown().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}
