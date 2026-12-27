#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
use {
    rsdns::clients::ClientConfig,
    std::{
        net::UdpSocket,
        thread::{self, JoinHandle},
        time::Duration,
    },
};

// Starts a UDP server on a free local port that answers two queries with
// FORMERR and the header alone, as systemd-resolved answers an RRSIG query.
// The query lifetime of the returned config ends after one second, so that a
// client that skips the reply fails rather than waits.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn serve_formerr() -> (ClientConfig, JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let server = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for _ in 0..2 {
            let Ok((_, client)) = sock.recv_from(&mut buf) else {
                return;
            };
            let mut msg = buf[..12].to_vec();
            msg[2] |= 0x80;
            msg[3] = 0x81;
            msg[4..].fill(0);
            sock.send_to(&msg, client).unwrap();
        }
    });
    let config = ClientConfig::with_nameserver(addr)
        .set_query_lifetime(Duration::from_secs(1))
        .set_query_timeout(None);
    (config, server)
}

// Checks that the std client takes a UDP reply without a question that
// reports FORMERR, simulating a server that sends the header alone.
#[cfg(feature = "net-std")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_std_udp_formerr_without_question() {
    use rsdns::{
        clients::std::Client,
        errors::kind,
        records::{Class, Type, data::A},
    };

    // query example.com. A twice from a server that answers FORMERR alone
    let (config, server) = serve_formerr();
    let mut client = Client::new(config).unwrap();
    let mut buf = [0u8; 512];
    let raw = client.query_raw("example.com.", Type::A, Class::IN, &mut buf);
    let rrset = client.query_rrset::<A>("example.com.", Class::IN);
    server.join().unwrap();

    // query_raw returns the header, query_rrset fails with FORMERR
    assert_eq!(raw.ok(), Some(12));
    assert!(matches!(rrset, Err(e) if e.kind() == kind::FORMERR));
}

// Checks that the tokio client takes a UDP reply without a question that
// reports FORMERR, simulating a server that sends the header alone.
#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_tokio_udp_formerr_without_question() {
    use rsdns::{
        clients::tokio::Client,
        errors::kind,
        records::{Class, Type, data::A},
    };

    // query example.com. A twice from a server that answers FORMERR alone
    let (config, server) = serve_formerr();
    let mut client = Client::new(config).await.unwrap();
    let mut buf = [0u8; 512];
    let raw = client
        .query_raw("example.com.", Type::A, Class::IN, &mut buf)
        .await;
    let rrset = client.query_rrset::<A>("example.com.", Class::IN).await;
    server.join().unwrap();

    // query_raw returns the header, query_rrset fails with FORMERR
    assert_eq!(raw.ok(), Some(12));
    assert!(matches!(rrset, Err(e) if e.kind() == kind::FORMERR));
}

// Checks that the smol client takes a UDP reply without a question that
// reports FORMERR, simulating a server that sends the header alone.
#[cfg(feature = "net-smol")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_smol_udp_formerr_without_question() {
    use rsdns::{
        clients::smol::Client,
        errors::kind,
        records::{Class, Type, data::A},
    };

    // query example.com. A twice from a server that answers FORMERR alone
    let (config, server) = serve_formerr();
    let (raw, rrset) = smol::block_on(async {
        let mut client = Client::new(config).await.unwrap();
        let mut buf = [0u8; 512];
        let raw = client
            .query_raw("example.com.", Type::A, Class::IN, &mut buf)
            .await;
        let rrset = client.query_rrset::<A>("example.com.", Class::IN).await;
        (raw, rrset)
    });
    server.join().unwrap();

    // query_raw returns the header, query_rrset fails with FORMERR
    assert_eq!(raw.ok(), Some(12));
    assert!(matches!(rrset, Err(e) if e.kind() == kind::FORMERR));
}
