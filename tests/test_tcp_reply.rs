#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
use {
    rsdns::{
        clients::{ClientConfig, ProtocolStrategy},
        errors::kind,
    },
    std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        thread::{self, JoinHandle},
    },
};

// Starts a TCP server on a free local port that reads one query and sends
// back the response that reply builds from it.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn serve(reply: fn(&[u8]) -> Vec<u8>) -> (ClientConfig, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).unwrap();
        let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut query).unwrap();
        let msg = reply(&query);
        let mut out = (msg.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&msg);
        stream.write_all(&out).unwrap();
    });
    let config = ClientConfig::with_nameserver(addr).set_protocol_strategy(ProtocolStrategy::Tcp);
    (config, server)
}

// The query sent back with QR set: a response with the ID and the question
// of the query.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn answer(query: &[u8]) -> Vec<u8> {
    let mut msg = query.to_vec();
    msg[2] |= 0x80;
    msg
}

// A response with the ID of the query and no question, such as a FORMERR
// that a server sends with the header alone.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn no_question(query: &[u8]) -> Vec<u8> {
    let mut msg = answer(query)[..12].to_vec();
    msg[3] |= 1;
    msg[4..].fill(0);
    msg
}

// A response to another query: the question of the query with another ID.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn other_id(query: &[u8]) -> Vec<u8> {
    let mut msg = answer(query);
    msg[1] ^= 0xff;
    msg
}

// A response to another question: the query for example.com. A with the
// type changed to AAAA.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn other_type(query: &[u8]) -> Vec<u8> {
    let mut msg = answer(query);
    msg[12 + 13 + 1] = 28;
    msg
}

// Checks that the std client returns a TCP response only when it answers
// the query, simulating a server that answers another query.
#[cfg(feature = "net-std")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_std_tcp_reply() {
    use rsdns::{
        clients::std::Client,
        records::{Class, Type},
    };

    for (reply, ok) in [
        (answer as fn(&[u8]) -> Vec<u8>, true),
        (no_question, true),
        (other_id, false),
        (other_type, false),
    ] {
        // query example.com. A over TCP from a server that sends reply
        let (config, server) = serve(reply);
        let mut client = Client::new(config).unwrap();
        let mut buf = [0u8; 512];
        let res = client.query_raw("example.com.", Type::A, Class::IN, &mut buf);
        server.join().unwrap();

        // the answer and the reply without a question are returned, a reply
        // to another query fails
        if ok {
            assert!(res.is_ok());
        } else {
            assert!(matches!(res, Err(e) if e.kind() == kind::UNEXPECTED_RESPONSE));
        }
    }
}

// Checks that the tokio client returns a TCP response only when it answers
// the query, simulating a server that answers another query.
#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_tokio_tcp_reply() {
    use rsdns::{
        clients::tokio::Client,
        records::{Class, Type},
    };

    for (reply, ok) in [
        (answer as fn(&[u8]) -> Vec<u8>, true),
        (no_question, true),
        (other_id, false),
        (other_type, false),
    ] {
        // query example.com. A over TCP from a server that sends reply
        let (config, server) = serve(reply);
        let mut client = Client::new(config).await.unwrap();
        let mut buf = [0u8; 512];
        let res = client
            .query_raw("example.com.", Type::A, Class::IN, &mut buf)
            .await;
        server.join().unwrap();

        // the answer and the reply without a question are returned, a reply
        // to another query fails
        if ok {
            assert!(res.is_ok());
        } else {
            assert!(matches!(res, Err(e) if e.kind() == kind::UNEXPECTED_RESPONSE));
        }
    }
}

// Checks that the smol client returns a TCP response only when it answers
// the query, simulating a server that answers another query.
#[cfg(feature = "net-smol")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_smol_tcp_reply() {
    use rsdns::{
        clients::smol::Client,
        records::{Class, Type},
    };

    for (reply, ok) in [
        (answer as fn(&[u8]) -> Vec<u8>, true),
        (no_question, true),
        (other_id, false),
        (other_type, false),
    ] {
        // query example.com. A over TCP from a server that sends reply
        let (config, server) = serve(reply);
        let res = smol::block_on(async {
            let mut client = Client::new(config).await.unwrap();
            let mut buf = [0u8; 512];
            client
                .query_raw("example.com.", Type::A, Class::IN, &mut buf)
                .await
        });
        server.join().unwrap();

        // the answer and the reply without a question are returned, a reply
        // to another query fails
        if ok {
            assert!(res.is_ok());
        } else {
            assert!(matches!(res, Err(e) if e.kind() == kind::UNEXPECTED_RESPONSE));
        }
    }
}
