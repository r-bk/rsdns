#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
use {
    rsdns::{
        clients::{ClientConfig, ProtocolStrategy},
        message::{Flags, RecordsSection, reader::MessageReader},
        records::{Opt, Type},
    },
    std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        thread::{self, JoinHandle},
    },
};

// Starts a TCP server on a free local port that reads one query and sends it
// back with QR set, so that the response carries the flags of the query.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn serve() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).unwrap();
        let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut msg).unwrap();
        msg[2] |= 0x80;
        stream.write_all(&len).unwrap();
        stream.write_all(&msg).unwrap();
    });
    (addr, server)
}

// The configuration to query the server at addr with: the default one, or
// with set one that also sets AD, CD, DO and CO.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn config(addr: SocketAddr, set: bool) -> ClientConfig {
    let conf = ClientConfig::with_nameserver(addr).set_protocol_strategy(ProtocolStrategy::Tcp);
    if set {
        conf.set_authentic_data(true)
            .set_checking_disabled(true)
            .set_dnssec_ok(true)
            .set_compact_answers_ok(true)
    } else {
        conf
    }
}

// The header flags of a response.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn flags(msg: &[u8]) -> Flags {
    MessageReader::new(msg).unwrap().header().unwrap().flags
}

// The OPT record of a response, its only additional record.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn opt(msg: &[u8]) -> Opt {
    let mut mr = MessageReader::new(msg).unwrap();
    mr.header().unwrap();
    mr.seek(RecordsSection::Additional).unwrap();
    let marker = mr.record_marker().unwrap();
    assert_eq!(marker.rtype(), Type::OPT);
    mr.opt_record(&marker).unwrap()
}

// Checks that the std client sets AD, CD, DO and CO in a query only when
// the configuration asks for them, simulating a server that echoes the query.
#[cfg(feature = "net-std")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_std_query_flags() {
    use rsdns::{clients::std::Client, records::Class};

    for set in [false, true] {
        // query example.com. A over TCP from a server that echoes the query
        let (addr, server) = serve();
        let config = config(addr, set);
        let mut client = Client::new(config).unwrap();
        let mut buf = [0u8; 512];
        let len = client
            .query_raw("example.com.", Type::A, Class::IN, &mut buf)
            .unwrap();
        server.join().unwrap();

        // the query carried AD, CD, DO and CO only when they were set, and RD
        // always
        let flags = flags(&buf[..len]);
        assert_eq!(flags.authentic_data(), set);
        assert_eq!(flags.checking_disabled(), set);
        assert!(flags.recursion_desired());
        let opt = opt(&buf[..len]);
        assert_eq!(opt.dnssec_ok(), set);
        assert_eq!(opt.compact_answers_ok(), set);
    }
}

// Checks that the tokio client sets AD, CD, DO and CO in a query only when
// the configuration asks for them, simulating a server that echoes the query.
#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_tokio_query_flags() {
    use rsdns::{clients::tokio::Client, records::Class};

    for set in [false, true] {
        // query example.com. A over TCP from a server that echoes the query
        let (addr, server) = serve();
        let config = config(addr, set);
        let mut client = Client::new(config).await.unwrap();
        let mut buf = [0u8; 512];
        let len = client
            .query_raw("example.com.", Type::A, Class::IN, &mut buf)
            .await
            .unwrap();
        server.join().unwrap();

        // the query carried AD, CD, DO and CO only when they were set, and RD
        // always
        let flags = flags(&buf[..len]);
        assert_eq!(flags.authentic_data(), set);
        assert_eq!(flags.checking_disabled(), set);
        assert!(flags.recursion_desired());
        let opt = opt(&buf[..len]);
        assert_eq!(opt.dnssec_ok(), set);
        assert_eq!(opt.compact_answers_ok(), set);
    }
}

// Checks that the smol client sets AD, CD, DO and CO in a query only when
// the configuration asks for them, simulating a server that echoes the query.
#[cfg(feature = "net-smol")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_smol_query_flags() {
    use rsdns::{clients::smol::Client, records::Class};

    for set in [false, true] {
        // query example.com. A over TCP from a server that echoes the query
        let (addr, server) = serve();
        let config = config(addr, set);
        let (buf, len) = smol::block_on(async {
            let mut client = Client::new(config).await.unwrap();
            let mut buf = [0u8; 512];
            let len = client
                .query_raw("example.com.", Type::A, Class::IN, &mut buf)
                .await
                .unwrap();
            (buf, len)
        });
        server.join().unwrap();

        // the query carried AD, CD, DO and CO only when they were set, and RD
        // always
        let flags = flags(&buf[..len]);
        assert_eq!(flags.authentic_data(), set);
        assert_eq!(flags.checking_disabled(), set);
        assert!(flags.recursion_desired());
        let opt = opt(&buf[..len]);
        assert_eq!(opt.dnssec_ok(), set);
        assert_eq!(opt.compact_answers_ok(), set);
    }
}
