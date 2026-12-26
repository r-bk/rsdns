// Checks that the std client resends a UDP query whose timeout ends while
// datagrams for other queries keep arriving, simulating a server that sends
// answers to other queries until the query comes again.
#[cfg(feature = "net-std")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_std_resend_among_other_answers() {
    use rsdns::{
        clients::{ClientConfig, std::Client},
        records::{Class, Type},
    };
    use std::{
        net::UdpSocket,
        thread,
        time::{Duration, Instant},
    };

    // a server that receives the query, then sends datagrams with another ID
    // until the query is resent, and answers the resent query
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (len, client) = sock.recv_from(&mut buf).unwrap();
        let mut other = buf[..len].to_vec();
        other[1] ^= 0xff;
        other[2] |= 0x80;
        sock.set_nonblocking(true).unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end {
            let _ = sock.send_to(&other, client);
            if let Ok((len, _)) = sock.recv_from(&mut buf) {
                buf[2] |= 0x80;
                sock.send_to(&buf[..len], client).unwrap();
                break;
            }
        }
    });

    // the query times out after 10 ms, while the datagrams keep arriving
    let config =
        ClientConfig::with_nameserver(addr).set_query_timeout(Some(Duration::from_millis(10)));
    let mut client = Client::new(config).unwrap();
    let mut buf = [0u8; 512];
    let res = client.query_raw("example.com.", Type::A, Class::IN, &mut buf);
    server.join().unwrap();

    // the resent query is answered
    assert!(res.is_ok(), "{res:?}");
}
