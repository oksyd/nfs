use super::*;

// A deliberately non-cryptographic provider, confined to unit tests, lets wire
// assertions distinguish the exact bytes protected by each GSS operation.
#[derive(Debug)]
struct TestProvider;
#[derive(Debug)]
struct TestContext;

impl GssProvider for TestProvider {
    fn create(&self) -> Result<Box<dyn GssContext>> {
        Ok(Box::new(TestContext))
    }
}

fn mic(bytes: &[u8]) -> Vec<u8> {
    let mut token = b"test-mic:".to_vec();
    token.extend_from_slice(bytes);
    token
}

impl GssContext for TestContext {
    fn step(&mut self, token: Option<&[u8]>) -> Result<GssStep> {
        match token {
            None => Ok(GssStep {
                token: b"init".to_vec(),
                complete: false,
            }),
            Some(b"continue") => Ok(GssStep {
                token: b"next".to_vec(),
                complete: false,
            }),
            Some(b"accepted") => Ok(GssStep {
                token: Vec::new(),
                complete: true,
            }),
            _ => Err(protocol("unexpected test token")),
        }
    }
    fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        Ok(mic(message))
    }
    fn verify_mic(&mut self, message: &[u8], token: &[u8]) -> Result<()> {
        if token == mic(message) {
            Ok(())
        } else {
            Err(protocol("MIC mismatch"))
        }
    }
    fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut token = b"test-encrypted:".to_vec();
        token.extend(message.iter().map(|value| value ^ 0xa5));
        Ok(token)
    }
    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        let token = token
            .strip_prefix(b"test-encrypted:")
            .ok_or_else(|| protocol("missing privacy"))?;
        Ok(token.iter().map(|value| value ^ 0xa5).collect())
    }
}

fn config(service: GssService) -> GssConfig {
    GssConfig::new(Arc::new(TestProvider), service)
}

fn reply(xid: u32, flavor: u32, verifier: &[u8], status: u32, data: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    for value in [xid, 1, 0, flavor] {
        encoder.write_u32(value);
    }
    encoder.write_opaque(verifier, 400).unwrap();
    encoder.write_u32(status);
    encoder.write_fixed_opaque(data);
    encoder.into_bytes()
}

fn init_reply(xid: u32, major: u32, handle: &[u8]) -> Vec<u8> {
    let mut result = Encoder::new();
    result.write_opaque(handle, MAX_HANDLE).unwrap();
    for value in [major, 0, 32] {
        result.write_u32(value);
    }
    result
        .write_opaque(
            if major == 0 { b"accepted" } else { b"continue" },
            MAX_TOKEN,
        )
        .unwrap();
    let verifier = if major == 0 {
        mic(&32_u32.to_be_bytes())
    } else {
        Vec::new()
    };
    reply(
        xid,
        if major == 0 { RPCSEC_GSS } else { 0 },
        &verifier,
        0,
        result.as_slice(),
    )
}

fn established(service: GssService) -> GssSession {
    let mut negotiation = GssNegotiation::new(&config(service), 100003, 4).unwrap();
    negotiation.request(1).unwrap();
    assert!(negotiation.accept(1, &init_reply(1, 0, b"ctx")).unwrap());
    negotiation.finish()
}

fn data_reply(xid: u32, service: GssService, sequence: u32, data: &[u8]) -> Vec<u8> {
    let mut protected = sequence.to_be_bytes().to_vec();
    protected.extend_from_slice(data);
    let mut result = Encoder::new();
    match service {
        GssService::None => result.write_fixed_opaque(data),
        GssService::Integrity => {
            result.write_opaque(&protected, usize::MAX).unwrap();
            result.write_opaque(&mic(&protected), usize::MAX).unwrap();
        }
        GssService::Privacy => result
            .write_opaque(&TestContext.wrap(&protected).unwrap(), usize::MAX)
            .unwrap(),
    }
    reply(
        xid,
        RPCSEC_GSS,
        &mic(&sequence.to_be_bytes()),
        0,
        result.as_slice(),
    )
}

#[test]
fn establishes_context_and_protects_all_three_services() {
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let mut session = established(service);
        let request = session.encode(5, 1, &7_u32).unwrap();
        let mut decoder = Decoder::new(&request);
        for value in [5, 0, 2, 100003, 4, 1, RPCSEC_GSS] {
            assert_eq!(decoder.read_u32().unwrap(), value);
        }
        let credential = decoder.read_opaque(400).unwrap();
        let mut credential = Decoder::new(credential);
        for value in [1, 0, 1, service as u32] {
            assert_eq!(credential.read_u32().unwrap(), value);
        }
        assert_eq!(credential.read_opaque(MAX_HANDLE).unwrap(), b"ctx");
        let header_length = request.len() - decoder.remaining();
        assert_eq!(decoder.read_u32().unwrap(), RPCSEC_GSS);
        assert_eq!(
            decoder.read_opaque(400).unwrap(),
            mic(&request[..header_length])
        );
        match service {
            GssService::None => assert_eq!(decoder.read_u32().unwrap(), 7),
            GssService::Integrity => {
                let protected = decoder.read_opaque(100).unwrap();
                assert_eq!(protected, [0, 0, 0, 1, 0, 0, 0, 7]);
                assert_eq!(decoder.read_opaque(100).unwrap(), mic(protected));
            }
            GssService::Privacy => {
                assert_eq!(
                    TestContext
                        .unwrap(decoder.read_opaque(100).unwrap())
                        .unwrap(),
                    [0, 0, 0, 1, 0, 0, 0, 7]
                );
            }
        }
        assert!(decoder.is_finished());
        assert_eq!(
            session
                .decode(5, &data_reply(5, service, 1, &9_u32.to_be_bytes()))
                .unwrap(),
            9_u32.to_be_bytes()
        );
    }
}

#[test]
fn negotiates_continue_init_with_stable_context_handle() {
    let mut negotiation = GssNegotiation::new(&config(GssService::Integrity), 100003, 4).unwrap();
    negotiation.request(1).unwrap();
    assert!(!negotiation.accept(1, &init_reply(1, 1, b"ctx")).unwrap());
    let request = negotiation.request(2).unwrap();
    let mut decoder = Decoder::new(&request[24..]);
    assert_eq!(decoder.read_u32().unwrap(), RPCSEC_GSS);
    let mut credential = Decoder::new(decoder.read_opaque(400).unwrap());
    assert_eq!(credential.read_u32().unwrap(), 1);
    assert_eq!(credential.read_u32().unwrap(), 2);
    assert!(negotiation.accept(2, &init_reply(2, 0, b"ctx")).unwrap());
}

#[test]
fn rejects_tampered_context_window_and_changed_handles() {
    let mut negotiation = GssNegotiation::new(&config(GssService::None), 100003, 4).unwrap();
    negotiation.request(1).unwrap();
    let mut response = init_reply(1, 0, b"ctx");
    response[20] ^= 1;
    assert!(negotiation.accept(1, &response).is_err());
    let mut negotiation = GssNegotiation::new(&config(GssService::None), 100003, 4).unwrap();
    negotiation.request(1).unwrap();
    assert!(!negotiation.accept(1, &init_reply(1, 1, b"ctx")).unwrap());
    negotiation.request(2).unwrap();
    assert!(negotiation.accept(2, &init_reply(2, 0, b"other")).is_err());
}

#[test]
fn rejects_downgraded_and_tampered_replies() {
    let mut session = established(GssService::Integrity);
    session.encode(5, 1, &7_u32).unwrap();
    assert!(session.decode(5, &reply(5, 0, &[], 0, &[])).is_err());
    let mut response = data_reply(5, GssService::Integrity, 1, &9_u32.to_be_bytes());
    let last = response.len() - 4;
    response[last] ^= 1;
    assert!(session.decode(5, &response).is_err());
    let wrong_sequence = data_reply(5, GssService::Integrity, 2, &9_u32.to_be_bytes());
    assert!(session.decode(5, &wrong_sequence).is_err());
}

#[test]
fn rejects_body_sequence_even_with_valid_reply_header_mic() {
    let mut session = established(GssService::Integrity);
    session.encode(5, 1, &7_u32).unwrap();
    let mut response = data_reply(5, GssService::Integrity, 2, &9_u32.to_be_bytes());
    // Verifier is 13 bytes (prefix + u32), with the sequence at offset 29.
    response[29..33].copy_from_slice(&1_u32.to_be_bytes());
    assert!(
        matches!(session.decode(5, &response), Err(Error::Protocol(message)) if message.contains("sequence mismatch"))
    );
}

#[test]
fn authenticates_rpc_accepted_errors_and_destroy() {
    let mut session = established(GssService::Privacy);
    session.encode(5, 1, &7_u32).unwrap();
    assert!(session.decode(5, &reply(5, 0, &[], 3, &[])).is_err());
    assert!(matches!(
        session.decode(5, &reply(5, RPCSEC_GSS, &mic(&1_u32.to_be_bytes()), 3, &[])),
        Err(Error::RpcAcceptedError { accept_stat: 3 })
    ));
    let destroy = session.destroy(6).unwrap();
    let mut decoder = Decoder::new(&destroy[24..]);
    decoder.read_u32().unwrap();
    let mut credential = Decoder::new(decoder.read_opaque(400).unwrap());
    credential.read_u32().unwrap();
    assert_eq!(credential.read_u32().unwrap(), 3);
    rpc::read_opaque_auth(&mut decoder).unwrap();
    assert!(decoder.is_finished());
    session
        .decode_destroy(6, &data_reply(6, GssService::Privacy, 2, &[]))
        .unwrap();
}

#[test]
fn requires_renegotiation_before_rpc_sequence_wraps() {
    let mut session = established(GssService::None);
    session.sequence = MAX_SEQ - 1;
    assert!(!session.matches(100003, 4));
    assert!(session.encode(5, 1, &()).is_err());
}

#[test]
fn data_server_authentication_requires_explicit_provider_support() {
    assert!(
        config(GssService::Privacy)
            .for_server("data.example.com")
            .is_err()
    );

    #[derive(Debug)]
    struct Retarget(std::sync::Mutex<Vec<String>>);
    impl GssProvider for Retarget {
        fn create(&self) -> Result<Box<dyn GssContext>> {
            TestProvider.create()
        }
        fn for_server(&self, host: &str) -> Result<Arc<dyn GssProvider>> {
            self.0.lock().unwrap().push(host.to_owned());
            Ok(Arc::new(TestProvider))
        }
    }
    let provider = Arc::new(Retarget(std::sync::Mutex::new(Vec::new())));
    for service in [GssService::None, GssService::Integrity, GssService::Privacy] {
        let redirected = GssConfig::new(provider.clone(), service)
            .for_server("data.example.com")
            .unwrap();
        assert_eq!(redirected.service(), service);
    }
    assert_eq!(*provider.0.lock().unwrap(), vec!["data.example.com"; 3]);
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
fn scripted_peer() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        for phase in 0..3 {
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let mut request = vec![0; (u32::from_be_bytes(size) & 0x7fff_ffff) as usize];
            stream.read_exact(&mut request).unwrap();
            let xid = u32::from_be_bytes(request[..4].try_into().unwrap());
            let mut decoder = Decoder::new(&request[24..]);
            assert_eq!(decoder.read_u32().unwrap(), RPCSEC_GSS);
            let mut credential = Decoder::new(decoder.read_opaque(400).unwrap());
            assert_eq!(credential.read_u32().unwrap(), 1);
            assert_eq!(credential.read_u32().unwrap(), [1, 0, 3][phase]);
            assert_eq!(credential.read_u32().unwrap(), phase as u32);
            let response = match phase {
                0 => init_reply(xid, 0, b"ctx"),
                1 => data_reply(xid, GssService::Integrity, 1, &42_u32.to_be_bytes()),
                _ => data_reply(xid, GssService::Integrity, 2, &[]),
            };
            stream
                .write_all(&(0x8000_0000 | response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        }
    });
    (addr, peer)
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_transport_negotiates_protects_and_destroys_context() {
    let (addr, peer) = scripted_peer();
    let mut client = rpc::RpcClient::connect_with_timeout(
        addr,
        Auth::Gss(config(GssService::Integrity)),
        Some(std::time::Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(
        client.call(100003, 4, 1, &7_u32).unwrap(),
        42_u32.to_be_bytes()
    );
    client.destroy_gss_context().unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_transport_negotiates_protects_and_destroys_context() {
    let (addr, peer) = scripted_peer();
    let mut client = crate::tokio_rpc::RpcClient::connect_with_timeout(
        addr,
        Auth::Gss(config(GssService::Integrity)),
        Some(std::time::Duration::from_secs(5)),
    )
    .await
    .unwrap();
    assert_eq!(
        client.call(100003, 4, 1, &7_u32).await.unwrap(),
        42_u32.to_be_bytes()
    );
    client.destroy_gss_context().await.unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_lease_stop_destroys_its_independent_gss_context() {
    let (addr, peer) = scripted_peer();
    let mut rpc = rpc::RpcClient::connect_with_timeout(
        addr,
        Auth::Gss(config(GssService::Integrity)),
        Some(std::time::Duration::from_secs(5)),
    )
    .unwrap();
    rpc.call(100003, 4, 1, &7_u32).unwrap();
    let lease = crate::v4::lease::BlockingLease::start(
        std::time::Duration::from_secs(3600),
        [9; 16],
        rpc,
        |_| panic!("stop must wake the worker before the heartbeat deadline"),
        rpc::RpcClient::destroy_gss_context,
    )
    .unwrap();
    let (session_id, result) = lease.stop();
    assert_eq!(session_id, [9; 16]);
    result.unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_lease_stop_destroys_its_independent_gss_context() {
    let (addr, peer) = scripted_peer();
    let mut rpc = crate::tokio_rpc::RpcClient::connect_with_timeout(
        addr,
        Auth::Gss(config(GssService::Integrity)),
        Some(std::time::Duration::from_secs(5)),
    )
    .await
    .unwrap();
    rpc.call(100003, 4, 1, &7_u32).await.unwrap();
    let (stop, stopped) = ::tokio::sync::oneshot::channel();
    let task = ::tokio::spawn(async move {
        stopped.await.unwrap();
        rpc.destroy_gss_context().await
    });
    let lease = crate::v4::lease::TokioLease {
        health: Arc::new(crate::v4::lease::LeaseHealth::default()),
        task,
        stop: Some(stop),
        session_id: [9; 16],
    };
    let (session_id, result) = lease.stop().await;
    assert_eq!(session_id, [9; 16]);
    result.unwrap();
    peer.join().unwrap();
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
fn udp_peer() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let peer = std::thread::spawn(move || {
        let mut request = [0; 65536];
        for phase in 0..3 {
            let (_, addr) = socket.recv_from(&mut request).unwrap();
            let xid = u32::from_be_bytes(request[..4].try_into().unwrap());
            let response = match phase {
                0 => init_reply(xid, 0, b"ctx"),
                1 => data_reply(xid, GssService::Privacy, 1, &42_u32.to_be_bytes()),
                _ => data_reply(xid, GssService::Privacy, 2, &[]),
            };
            socket.send_to(&response, addr).unwrap();
        }
    });
    (addr, peer)
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_udp_negotiates_protects_and_destroys_context() {
    let (addr, peer) = udp_peer();
    let mut client = crate::v3::blocking_rpc::RpcClient::connect_transport(
        addr,
        Auth::Gss(config(GssService::Privacy)),
        Some(std::time::Duration::from_secs(5)),
        crate::v3::Transport::Udp,
    )
    .unwrap();
    assert_eq!(
        client.call(100003, 3, 1, &7_u32).unwrap(),
        42_u32.to_be_bytes()
    );
    client.destroy_gss_context().unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test(flavor = "current_thread")]
async fn tokio_udp_negotiates_protects_and_destroys_context() {
    let (addr, peer) = udp_peer();
    let mut client = crate::v3::tokio_rpc::RpcClient::connect_transport(
        addr,
        Auth::Gss(config(GssService::Privacy)),
        Some(std::time::Duration::from_secs(5)),
        crate::v3::Transport::Udp,
    )
    .await
    .unwrap();
    assert_eq!(
        client.call(100003, 3, 1, &7_u32).await.unwrap(),
        42_u32.to_be_bytes()
    );
    client.destroy_gss_context().await.unwrap();
    peer.join().unwrap();
}

#[cfg(feature = "blocking")]
#[test]
fn renews_expired_context_before_sending_next_application_request() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Debug)]
    struct Provider {
        refresh: Arc<AtomicBool>,
        contexts: AtomicUsize,
    }
    #[derive(Debug)]
    struct Context(Arc<AtomicBool>);
    impl GssProvider for Provider {
        fn create(&self) -> Result<Box<dyn GssContext>> {
            self.contexts.fetch_add(1, Ordering::SeqCst);
            self.refresh.store(false, Ordering::SeqCst);
            Ok(Box::new(Context(self.refresh.clone())))
        }
    }
    impl GssContext for Context {
        fn needs_refresh(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
        fn step(&mut self, token: Option<&[u8]>) -> Result<GssStep> {
            TestContext.step(token)
        }
        fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
            TestContext.get_mic(message)
        }
        fn verify_mic(&mut self, message: &[u8], mic: &[u8]) -> Result<()> {
            TestContext.verify_mic(message, mic)
        }
        fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>> {
            TestContext.wrap(message)
        }
        fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
            TestContext.unwrap(token)
        }
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        for phase in 0..4 {
            let mut size = [0; 4];
            stream.read_exact(&mut size).unwrap();
            let mut request = vec![0; (u32::from_be_bytes(size) & 0x7fff_ffff) as usize];
            stream.read_exact(&mut request).unwrap();
            let xid = u32::from_be_bytes(request[..4].try_into().unwrap());
            let response = if phase % 2 == 0 {
                init_reply(xid, 0, b"ctx")
            } else {
                data_reply(xid, GssService::Integrity, 1, &42_u32.to_be_bytes())
            };
            stream
                .write_all(&(0x8000_0000 | response.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&response).unwrap();
        }
    });
    let provider = Arc::new(Provider {
        refresh: Arc::new(AtomicBool::new(false)),
        contexts: AtomicUsize::new(0),
    });
    let config = GssConfig::new(provider.clone(), GssService::Integrity);
    let mut client = rpc::RpcClient::connect_with_timeout(
        addr,
        Auth::Gss(config),
        Some(std::time::Duration::from_secs(5)),
    )
    .unwrap();
    assert_eq!(
        client.call(100003, 4, 1, &7_u32).unwrap(),
        42_u32.to_be_bytes()
    );
    provider.refresh.store(true, Ordering::SeqCst);
    assert_eq!(
        client.call(100003, 4, 1, &8_u32).unwrap(),
        42_u32.to_be_bytes()
    );
    assert_eq!(provider.contexts.load(Ordering::SeqCst), 2);
    peer.join().unwrap();
}

#[test]
fn reverse_callback_rejects_downgrade_tampering_and_replay() {
    use crate::v4::{
        CallbackSecParms,
        callback::{CALLBACK_PROGRAM, CallbackDispatcher, CallbackHandler},
    };
    struct Noop;
    impl CallbackHandler for Noop {}
    let session = SharedSession::new(established(GssService::Privacy));
    let CallbackSecParms::RpcSecGss {
        handle_from_server,
        handle_from_client,
        ..
    } = session.parms().unwrap()
    else {
        panic!()
    };
    assert_eq!(handle_from_server, b"ctx");
    let dispatcher = CallbackDispatcher::new(CALLBACK_PROGRAM, 0, Some([3; 16]), Arc::new(Noop))
        .with_reverse(session);
    let mut initiator = established(GssService::Privacy);
    initiator.program = CALLBACK_PROGRAM;
    initiator.version = 1;
    initiator.handle = handle_from_client;
    let mut plain = header(1, CALLBACK_PROGRAM, 1, 0);
    for _ in 0..4 {
        plain.write_u32(0);
    }
    let rejected = dispatcher.dispatch(plain.as_slice()).unwrap();
    assert!(rpc::decode_reply(1, &rejected).is_err());
    let wire = initiator.encode(2, 0, &()).unwrap();
    let mut tampered = wire.clone();
    tampered[3] ^= 1;
    let rejected = dispatcher.dispatch(&tampered).unwrap();
    assert!(rpc::decode_reply(3, &rejected).is_err());
    let reply = dispatcher.dispatch(&wire).unwrap();
    assert!(initiator.decode(2, &reply).unwrap().is_empty());
    assert!(dispatcher.dispatch(&wire).unwrap().is_empty());
}
