use super::Transport;
#[cfg(feature = "blocking")]
use crate::Error;
use crate::Result;
use crate::rpc::Auth;
use std::net::UdpSocket;
use std::time::Duration;

fn reply(xid: &[u8], value: u32) -> Vec<u8> {
    let mut bytes = Vec::from(xid);
    for word in [1u32, 0, 0, 0, 0, value] {
        bytes.extend_from_slice(&word.to_be_bytes());
    }
    bytes
}
fn peer(stale_first: bool) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let task = std::thread::spawn(move || {
        let mut request = [0; 1024];
        let (len, remote) = socket.recv_from(&mut request).unwrap();
        assert_eq!(len, 40); // No TCP record marker on UDP.
        assert_eq!(u32::from_be_bytes(request[8..12].try_into().unwrap()), 2);
        if stale_first {
            let stale = u32::from_be_bytes(request[..4].try_into().unwrap()).wrapping_sub(1);
            socket
                .send_to(&reply(&stale.to_be_bytes(), 99), remote)
                .unwrap();
        }
        socket.send_to(&reply(&request[..4], 42), remote).unwrap();
    });
    (addr, task)
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_udp_filters_xids_and_omits_record_marker() -> Result<()> {
    let (addr, task) = peer(true);
    let mut rpc = super::blocking_rpc::RpcClient::connect_transport(
        addr,
        Auth::none(),
        Some(Duration::from_secs(2)),
        Transport::Udp,
    )?;
    assert_eq!(rpc.call(100003, 3, 0, &())?, 42u32.to_be_bytes());
    task.join().unwrap();
    Ok(())
}

#[cfg(feature = "tokio")]
#[::tokio::test(flavor = "current_thread")]
async fn tokio_udp_filters_xids_and_omits_record_marker() -> Result<()> {
    let (addr, task) = peer(true);
    let mut rpc = super::tokio_rpc::RpcClient::connect_transport(
        addr,
        Auth::none(),
        Some(Duration::from_secs(2)),
        Transport::Udp,
    )
    .await?;
    assert_eq!(rpc.call(100003, 3, 0, &()).await?, 42u32.to_be_bytes());
    task.join().unwrap();
    Ok(())
}

#[cfg(feature = "blocking")]
#[test]
fn blocking_udp_timeout_does_not_replay_mutation() -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut rpc = super::blocking_rpc::RpcClient::connect_transport(
        socket.local_addr()?,
        Auth::none(),
        Some(Duration::from_millis(20)),
        Transport::Udp,
    )?;
    assert!(matches!(
        rpc.call(100003, 3, 7, &()),
        Err(Error::OutcomeUnknown(_))
    ));
    let mut request = [0; 1024];
    assert_eq!(socket.recv(&mut request)?, 40);
    assert!(socket.recv(&mut request).is_err());
    Ok(())
}

#[cfg(feature = "tokio")]
#[::tokio::test(flavor = "current_thread")]
async fn tokio_udp_cancelled_reply_is_discarded_by_next_call() -> Result<()> {
    let socket = ::tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let task = ::tokio::spawn(async move {
        let mut buf = [0; 1024];
        let (_, remote) = socket.recv_from(&mut buf).await.unwrap();
        let old_xid = buf[..4].to_vec();
        let (_, remote2) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(remote, remote2);
        socket.send_to(&reply(&old_xid, 99), remote).await.unwrap();
        socket.send_to(&reply(&buf[..4], 42), remote).await.unwrap();
    });
    let mut rpc = super::tokio_rpc::RpcClient::connect_transport(
        addr,
        Auth::none(),
        Some(Duration::from_secs(2)),
        Transport::Udp,
    )
    .await?;
    assert!(
        ::tokio::time::timeout(Duration::from_millis(20), rpc.call(100003, 3, 0, &()))
            .await
            .is_err()
    );
    assert_eq!(rpc.call(100003, 3, 0, &()).await?, 42u32.to_be_bytes());
    task.await.unwrap();
    Ok(())
}

#[test]
fn udp_payload_cap_accounts_for_rpc_headers() {
    assert_eq!(Transport::Udp.transfer_limit(128 * 1024), 60 * 1024);
    assert_eq!(Transport::Tcp.transfer_limit(128 * 1024), 128 * 1024);
    assert!(super::transport::check_request_size(&vec![0; 65508]).is_err());
}
