#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
use {
    rsdns::{
        clients::{ClientConfig, ProtocolStrategy},
        errors::{Error, kind},
    },
    std::{
        io::{ErrorKind, Read, Write},
        net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
        thread::{self, JoinHandle},
        time::{Duration, Instant},
    },
};

// What the server sends back to a query: a reply with the RCODE and a
// COOKIE option that echoes the client cookie, one with another client
// cookie, one without a COOKIE option, one whose OPT record holds an option
// that runs past it, or a truncated reply cut in the middle of a record.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
#[derive(Clone, Copy)]
enum Reply {
    Good(u16),
    Forged(u16),
    NoCookie(u16),
    Unreadable(u16),
    Cut,
}

// The transport of a query.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
#[derive(Clone, Copy, Debug, PartialEq)]
enum Via {
    Udp,
    Tcp,
}

// The transport and the COOKIE option length of each query that a server
// takes.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
type Seen = Vec<(Via, Option<usize>)>;

// A client with cookies that sends queries to a server following a
// script: each step takes one query over a transport and sends replies to
// it. query_timeout is that of the client, and None sends no query again
// over UDP. outcomes holds the low four bits of the RCODE of each query, or
// None when the query fails with UNEXPECTED_RESPONSE; seen holds the
// transport and the length of the COOKIE option of each query that the
// server takes.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
struct Case {
    strategy: ProtocolStrategy,
    query_timeout: Option<Duration>,
    script: &'static [(Via, &'static [Reply])],
    outcomes: &'static [Option<u8>],
    seen: &'static [(Via, Option<usize>)],
}

#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
const CASES: &[Case] = &[
    // BADCOOKIE twice over UDP: the query goes again with the server
    // cookie, and then over TCP
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(23)]),
            (Via::Udp, &[Reply::Good(23)]),
            (Via::Tcp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Tcp, Some(16)),
        ],
    },
    // BADCOOKIE twice when TCP is forbidden: the second is the response
    Case {
        strategy: ProtocolStrategy::NoTcp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(23)]),
            (Via::Udp, &[Reply::Good(23)]),
        ],
        outcomes: &[Some(7)],
        seen: &[(Via::Udp, Some(8)), (Via::Udp, Some(16))],
    },
    // BADCOOKIE over TCP: the query goes again over TCP with the server
    // cookie
    Case {
        strategy: ProtocolStrategy::Tcp,
        query_timeout: None,
        script: &[
            (Via::Tcp, &[Reply::Good(23)]),
            (Via::Tcp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0)],
        seen: &[(Via::Tcp, Some(8)), (Via::Tcp, Some(16))],
    },
    // a forged reply before the real one over UDP: the forged one is
    // dropped
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[(Via::Udp, &[Reply::Forged(5), Reply::Good(0)])],
        outcomes: &[Some(0)],
        seen: &[(Via::Udp, Some(8))],
    },
    // a reply without a COOKIE option before the real one over UDP, once
    // the server cookie is known: the query goes on over TCP, and the next
    // query sends the server cookie again
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::NoCookie(5), Reply::Good(0)]),
            (Via::Tcp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Tcp, Some(16)),
            (Via::Udp, Some(16)),
        ],
    },
    // the same when TCP is forbidden: the reply without a COOKIE option is
    // dropped, and the real one caches the server cookie again
    Case {
        strategy: ProtocolStrategy::NoTcp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::NoCookie(5), Reply::Good(0)]),
            (Via::Udp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Udp, Some(16)),
        ],
    },
    // a forwarder that answers from its cache without a COOKIE option, once
    // the server cookie is known: the query goes on over TCP, whose reply
    // without one is taken and forgets the server cookie; the next query
    // sends a new client cookie alone, and the one after none
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
            (Via::Tcp, &[Reply::NoCookie(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Tcp, Some(16)),
            (Via::Udp, Some(8)),
            (Via::Udp, None),
        ],
    },
    // a forwarder that answers from its cache without a COOKIE option, once
    // the server cookie is known, when TCP is forbidden: the reply without
    // one is dropped, the query goes again after the query timeout with a
    // new client cookie alone, and the reply without one to it is taken;
    // the next query sends none
    Case {
        strategy: ProtocolStrategy::NoTcp,
        query_timeout: Some(Duration::from_millis(200)),
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Udp, Some(8)),
            (Via::Udp, None),
        ],
    },
    // a server that stops sending cookies over TCP: its reply without one
    // is taken and forgets the server cookie, the next query sends a new
    // client cookie alone, and the one after none
    Case {
        strategy: ProtocolStrategy::Tcp,
        query_timeout: None,
        script: &[
            (Via::Tcp, &[Reply::Good(0)]),
            (Via::Tcp, &[Reply::NoCookie(0)]),
            (Via::Tcp, &[Reply::NoCookie(0)]),
            (Via::Tcp, &[Reply::NoCookie(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Tcp, Some(8)),
            (Via::Tcp, Some(16)),
            (Via::Tcp, Some(8)),
            (Via::Tcp, None),
        ],
    },
    // a reply with another client cookie over TCP: the query fails
    Case {
        strategy: ProtocolStrategy::Tcp,
        query_timeout: None,
        script: &[(Via::Tcp, &[Reply::Forged(0)])],
        outcomes: &[None],
        seen: &[(Via::Tcp, Some(8))],
    },
    // a truncated reply cut in the middle of a record, once the server
    // cookie is known: the query goes on over TCP with the server cookie
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::Cut]),
            (Via::Tcp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Tcp, Some(16)),
        ],
    },
    // a reply that cannot be read to a query without a server cookie: it is
    // taken, and the next query carries a client cookie again
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Unreadable(5)]),
            (Via::Udp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(5), Some(0)],
        seen: &[(Via::Udp, Some(8)), (Via::Udp, Some(8))],
    },
    // a reply that cannot be read before the real one over UDP, once the
    // server cookie is known: the query goes on over TCP with the server
    // cookie
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::Unreadable(5), Reply::Good(0)]),
            (Via::Tcp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Tcp, Some(16)),
        ],
    },
    // the same when TCP is forbidden: the reply that cannot be read is
    // dropped, and the real one caches the server cookie again
    Case {
        strategy: ProtocolStrategy::NoTcp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::Good(0)]),
            (Via::Udp, &[Reply::Unreadable(5), Reply::Good(0)]),
            (Via::Udp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(0), Some(0), Some(0)],
        seen: &[
            (Via::Udp, Some(8)),
            (Via::Udp, Some(16)),
            (Via::Udp, Some(16)),
        ],
    },
    // replies that cannot be read over TCP: the one to a query without a
    // server cookie is taken, and so is the one to a query with the server
    // cookie, which forgets it; the next query sends a new client cookie
    // alone
    Case {
        strategy: ProtocolStrategy::Tcp,
        query_timeout: None,
        script: &[
            (Via::Tcp, &[Reply::Unreadable(5)]),
            (Via::Tcp, &[Reply::Good(0)]),
            (Via::Tcp, &[Reply::Unreadable(5)]),
            (Via::Tcp, &[Reply::Good(0)]),
        ],
        outcomes: &[Some(5), Some(0), Some(5), Some(0)],
        seen: &[
            (Via::Tcp, Some(8)),
            (Via::Tcp, Some(8)),
            (Via::Tcp, Some(16)),
            (Via::Tcp, Some(8)),
        ],
    },
    // a server without cookies: its reply is taken, and the next query
    // carries no COOKIE option
    Case {
        strategy: ProtocolStrategy::Udp,
        query_timeout: None,
        script: &[
            (Via::Udp, &[Reply::NoCookie(0)]),
            (Via::Udp, &[Reply::NoCookie(0)]),
        ],
        outcomes: &[Some(0), Some(0)],
        seen: &[(Via::Udp, Some(8)), (Via::Udp, None)],
    },
];

// The data of the COOKIE option of a query, the last option that the
// client writes.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn query_cookie(query: &[u8]) -> Option<Vec<u8>> {
    [8, 16, 24, 32, 40].into_iter().find_map(|len| {
        let at = query.len().checked_sub(len + 4)?;
        let header = [0, 10, 0, len as u8];
        (query[at..at + 4] == header).then(|| query[at + 4..].to_vec())
    })
}

// The reply to a query: its header with QR set and its question, followed
// by what reply asks for.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn build(query: &[u8], reply: Reply) -> Vec<u8> {
    let mut end = 12;
    while query[end] != 0 {
        end += query[end] as usize + 1;
    }
    let mut msg = query[..end + 5].to_vec();
    msg[2] |= 0x80;
    msg[6..12].fill(0);

    let client = query_cookie(query).map(|c| c[..8].to_vec());
    let (rcode, cookie) = match reply {
        Reply::Good(rcode) => (rcode, client),
        Reply::Forged(rcode) => (rcode, client.map(|c| c.iter().map(|b| !b).collect())),
        Reply::NoCookie(rcode) | Reply::Unreadable(rcode) => (rcode, None),
        Reply::Cut => {
            msg[2] |= 0x02;
            msg[7] = 1;
            msg.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
            return msg;
        }
    };

    let mut options = Vec::new();
    if let Reply::Unreadable(_) = reply {
        options.extend_from_slice(&[0, 3, 0, 20]);
    }
    if let Some(client) = cookie {
        options.extend_from_slice(&[0, 10, 0, 16]);
        options.extend_from_slice(&client);
        options.extend_from_slice(&[0x55; 8]);
    }
    msg[3] = (msg[3] & 0xf0) | (rcode & 0xf) as u8;
    msg[11] = 1;
    msg.extend_from_slice(&[0, 0, 41, 4, 0xd0, (rcode >> 4) as u8, 0, 0, 0]);
    msg.extend_from_slice(&(options.len() as u16).to_be_bytes());
    msg.extend_from_slice(&options);
    msg
}

// Accepts a TCP connection, or panics after five seconds.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn accept(listener: &TcpListener) -> TcpStream {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < end => {
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("no TCP connection: {e}"),
        }
    }
}

// Binds a TCP listener and a UDP socket to one free local port, trying
// another port while UDP cannot bind to the one that TCP got. Windows
// excludes runs of ports from one protocol alone and hands out the ports
// of a protocol one after another, so try as many ports as there are to
// get past such a run.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn bind() -> (UdpSocket, TcpListener) {
    for _ in 0..u16::MAX {
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()) {
            return (udp, tcp);
        }
    }
    panic!("no local port is free over both TCP and UDP");
}

// Starts a server on a free local port of UDP and TCP that follows the
// script, and returns the transport and COOKIE option length of each query
// it takes when it ends.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn serve(script: &'static [(Via, &'static [Reply])]) -> (SocketAddr, JoinHandle<Seen>) {
    let (udp, tcp) = bind();
    let addr = udp.local_addr().unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        for &(via, replies) in script {
            match via {
                Via::Udp => {
                    let (len, client) = udp.recv_from(&mut buf).unwrap();
                    seen.push((via, query_cookie(&buf[..len]).map(|c| c.len())));
                    for &reply in replies {
                        udp.send_to(&build(&buf[..len], reply), client).unwrap();
                    }
                }
                Via::Tcp => {
                    let mut stream = accept(&tcp);
                    let mut len = [0u8; 2];
                    stream.read_exact(&mut len).unwrap();
                    let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                    stream.read_exact(&mut query).unwrap();
                    seen.push((via, query_cookie(&query).map(|c| c.len())));
                    let msg = build(&query, replies[0]);
                    let mut out = (msg.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&msg);
                    stream.write_all(&out).unwrap();
                }
            }
        }
        seen
    });
    (addr, server)
}

// The configuration of a client with cookies of the case, for the server.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn config(case: &Case, addr: SocketAddr) -> ClientConfig {
    ClientConfig::with_nameserver(addr)
        .set_protocol_strategy(case.strategy)
        .set_query_lifetime(Duration::from_secs(2))
        .set_query_timeout(case.query_timeout)
        .set_dns_cookies(true)
}

// Checks the outcome of a query against the low four bits of the RCODE it
// expects, or against UNEXPECTED_RESPONSE.
#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn check(res: Result<usize, Error>, buf: &[u8], expected: Option<u8>) {
    match expected {
        Some(rcode) => {
            assert!(res.is_ok(), "{res:?}");
            assert_eq!(buf[3] & 0xf, rcode);
        }
        None => assert!(matches!(res, Err(e) if e.kind() == kind::UNEXPECTED_RESPONSE)),
    }
}

// Checks that the std client sends and checks DNS cookies, simulating
// servers that answer BADCOOKIE, send forged, truncated or unreadable
// replies, answer from a cache without cookies, stop sending cookies or
// never send them.
#[cfg(feature = "net-std")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_std_cookies() {
    use rsdns::{
        clients::std::Client,
        records::{Class, Type},
    };

    for case in CASES {
        // send the queries of the case to a server that follows its script
        let (addr, server) = serve(case.script);
        let mut client = Client::new(config(case, addr)).unwrap();
        let mut buf = [0u8; 512];
        for &expected in case.outcomes {
            let res = client.query_raw("example.com.", Type::A, Class::IN, &mut buf);
            check(res, &buf, expected);
        }

        // the server took the queries that the case expects
        assert_eq!(server.join().unwrap(), case.seen);
    }
}

// Checks that the tokio client sends and checks DNS cookies, simulating
// servers that answer BADCOOKIE, send forged, truncated or unreadable
// replies, answer from a cache without cookies, stop sending cookies or
// never send them.
#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_tokio_cookies() {
    use rsdns::{
        clients::tokio::Client,
        records::{Class, Type},
    };

    for case in CASES {
        // send the queries of the case to a server that follows its script
        let (addr, server) = serve(case.script);
        let mut client = Client::new(config(case, addr)).await.unwrap();
        let mut buf = [0u8; 512];
        for &expected in case.outcomes {
            let res = client
                .query_raw("example.com.", Type::A, Class::IN, &mut buf)
                .await;
            check(res, &buf, expected);
        }

        // the server took the queries that the case expects
        assert_eq!(server.join().unwrap(), case.seen);
    }
}

// Checks that the smol client sends and checks DNS cookies, simulating
// servers that answer BADCOOKIE, send forged, truncated or unreadable
// replies, answer from a cache without cookies, stop sending cookies or
// never send them.
#[cfg(feature = "net-smol")]
#[test]
#[cfg_attr(miri, ignore)]
fn test_smol_cookies() {
    use rsdns::{
        clients::smol::Client,
        records::{Class, Type},
    };

    for case in CASES {
        // send the queries of the case to a server that follows its script
        let (addr, server) = serve(case.script);
        smol::block_on(async {
            let mut client = Client::new(config(case, addr)).await.unwrap();
            let mut buf = [0u8; 512];
            for &expected in case.outcomes {
                let res = client
                    .query_raw("example.com.", Type::A, Class::IN, &mut buf)
                    .await;
                check(res, &buf, expected);
            }
        });

        // the server took the queries that the case expects
        assert_eq!(server.join().unwrap(), case.seen);
    }
}
