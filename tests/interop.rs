#![cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]

use rsdns::{
    clients::{ClientConfig, EDns, ProtocolStrategy},
    errors::{Error, kind},
    message::{Header, RCode, RecordsSection, reader::MessageReader},
    records::{
        Class, EdnsOption, EdnsOptionCode, Opt, RecordSet, Type,
        data::{A, Mx, RData, Soa, Txt},
        options::{
            ClientSubnet, Cookie, Expire, ExtendedDnsError, ExtendedDnsErrorCode, OptionData,
            TcpKeepalive,
        },
    },
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[path = "interop/types.rs"]
mod types;

type Response = Result<Vec<u8>, Error>;

type Runner = fn(ClientConfig, &[(&str, Type)]) -> Vec<Response>;

// The clients that the features enable, by name.
const CLIENTS: &[(&str, Runner)] = &[
    #[cfg(feature = "net-std")]
    ("std", query_std),
    #[cfg(feature = "net-tokio")]
    ("tokio", query_tokio),
    #[cfg(feature = "net-smol")]
    ("smol", query_smol),
];

// A server that tests/interop/run.sh starts: its name, and the environment
// variable that holds its IP address.
#[derive(Clone, Copy)]
struct Server {
    name: &'static str,
    var: &'static str,
}

const BIND: Server = Server {
    name: "bind",
    var: "RSDNS_INTEROP_BIND",
};

const PDNS: Server = Server {
    name: "pdns",
    var: "RSDNS_INTEROP_PDNS",
};

const DNSMASQ: Server = Server {
    name: "dnsmasq",
    var: "RSDNS_INTEROP_DNSMASQ",
};

impl Server {
    // The address of the server, on port 53.
    fn addr(self) -> SocketAddr {
        let var = self.var;
        let ip = std::env::var(var)
            .unwrap_or_else(|_| panic!("{var} is not set: run tests/interop/run.sh"));
        SocketAddr::new(ip.parse::<IpAddr>().unwrap(), 53)
    }
}

// Sends the queries in order with one std client.
#[cfg(feature = "net-std")]
fn query_std(config: ClientConfig, queries: &[(&str, Type)]) -> Vec<Response> {
    let mut client = rsdns::clients::std::Client::new(config).unwrap();
    let mut responses = Vec::new();
    for &(qname, qtype) in queries {
        let mut buf = vec![0; 65535];
        let res = client.query_raw(qname, qtype, Class::IN, &mut buf);
        responses.push(res.map(|len| buf[..len].to_vec()));
    }
    responses
}

// Sends the queries in order with one tokio client.
#[cfg(feature = "net-tokio")]
fn query_tokio(config: ClientConfig, queries: &[(&str, Type)]) -> Vec<Response> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut client = rsdns::clients::tokio::Client::new(config).await.unwrap();
        let mut responses = Vec::new();
        for &(qname, qtype) in queries {
            let mut buf = vec![0; 65535];
            let res = client.query_raw(qname, qtype, Class::IN, &mut buf).await;
            responses.push(res.map(|len| buf[..len].to_vec()));
        }
        responses
    })
}

// Sends the queries in order with one smol client.
#[cfg(feature = "net-smol")]
fn query_smol(config: ClientConfig, queries: &[(&str, Type)]) -> Vec<Response> {
    smol::block_on(async {
        let mut client = rsdns::clients::smol::Client::new(config).await.unwrap();
        let mut responses = Vec::new();
        for &(qname, qtype) in queries {
            let mut buf = vec![0; 65535];
            let res = client.query_raw(qname, qtype, Class::IN, &mut buf).await;
            responses.push(res.map(|len| buf[..len].to_vec()));
        }
        responses
    })
}

// Sends the queries in order with one client of each kind, and returns the
// responses that each client got, by its name. Fails on a query that fails.
fn query(config: &ClientConfig, queries: &[(&str, Type)]) -> Vec<(&'static str, Vec<Vec<u8>>)> {
    CLIENTS
        .iter()
        .map(|&(name, runner)| {
            let responses = runner(config.clone(), queries)
                .into_iter()
                .map(|res| res.unwrap_or_else(|e| panic!("{name} {}: {e}", config.nameserver())))
                .collect();
            (name, responses)
        })
        .collect()
}

// Queries the record set of a name in a class with one std client.
#[cfg(feature = "net-std")]
fn rrset_std<D: RData>(
    config: ClientConfig,
    qname: &str,
    qclass: Class,
) -> Result<RecordSet<D>, Error> {
    let mut client = rsdns::clients::std::Client::new(config).unwrap();
    client.query_rrset(qname, qclass)
}

// Queries the record set of a name in a class with one tokio client.
#[cfg(feature = "net-tokio")]
fn rrset_tokio<D: RData>(
    config: ClientConfig,
    qname: &str,
    qclass: Class,
) -> Result<RecordSet<D>, Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut client = rsdns::clients::tokio::Client::new(config).await.unwrap();
        client.query_rrset(qname, qclass).await
    })
}

// Queries the record set of a name in a class with one smol client.
#[cfg(feature = "net-smol")]
fn rrset_smol<D: RData>(
    config: ClientConfig,
    qname: &str,
    qclass: Class,
) -> Result<RecordSet<D>, Error> {
    smol::block_on(async {
        let mut client = rsdns::clients::smol::Client::new(config).await.unwrap();
        client.query_rrset(qname, qclass).await
    })
}

type RrsetRunner<D> = fn(ClientConfig, &str, Class) -> Result<RecordSet<D>, Error>;

// Queries the record set of a name in a class with one client of each kind,
// and returns what each client got, by its name.
fn rrsets<D: RData>(
    config: &ClientConfig,
    qname: &str,
    qclass: Class,
) -> Vec<(&'static str, Result<RecordSet<D>, Error>)> {
    let runners: &[(&str, RrsetRunner<D>)] = &[
        #[cfg(feature = "net-std")]
        ("std", rrset_std::<D>),
        #[cfg(feature = "net-tokio")]
        ("tokio", rrset_tokio::<D>),
        #[cfg(feature = "net-smol")]
        ("smol", rrset_smol::<D>),
    ];
    runners
        .iter()
        .map(|&(name, runner)| (name, runner(config.clone(), qname, qclass)))
        .collect()
}

// The addresses of a record set of A records, in ascending order.
fn addresses(rrset: &RecordSet<A>) -> Vec<Ipv4Addr> {
    let mut addresses: Vec<Ipv4Addr> = rrset.rdata.iter().map(|a| a.address).collect();
    addresses.sort();
    addresses
}

// The header of a response.
fn header(msg: &[u8]) -> Header {
    MessageReader::new(msg).unwrap().header().unwrap()
}

// The OPT record of a response and the options it holds.
fn opt(msg: &[u8]) -> (Opt, Vec<(EdnsOptionCode, Vec<u8>)>) {
    let mut mr = MessageReader::new(msg).unwrap();
    mr.header().unwrap();
    mr.seek(RecordsSection::Additional).unwrap();
    while mr.has_records() {
        let marker = mr.record_marker().unwrap();
        if marker.rtype() == Type::OPT {
            let options = mr
                .edns_options_at(&marker)
                .unwrap()
                .map(|o| {
                    let o = o.unwrap();
                    (o.code, o.data.to_vec())
                })
                .collect();
            return (mr.opt_record(&marker).unwrap(), options);
        }
        mr.skip_record_data(&marker).unwrap();
    }
    panic!("no OPT record");
}

// The RCODE of a response, extended by its OPT record.
fn rcode(msg: &[u8]) -> RCode {
    let base = header(msg).flags.response_code();
    RCode::extended(base, opt(msg).0.rcode_extension())
}

// The data of every option of a code in a response, read as D.
fn options<D: OptionData>(msg: &[u8], code: EdnsOptionCode) -> Vec<D> {
    let (_, options) = opt(msg);
    options
        .iter()
        .filter(|(c, _)| *c == code)
        .map(|(c, data)| EdnsOption { code: *c, data }.data_as().unwrap())
        .collect()
}

// The data of the only option of a code in a response.
fn option<D: OptionData>(msg: &[u8], code: EdnsOptionCode) -> D {
    let mut all = options(msg, code);
    assert_eq!(all.len(), 1, "{code:?}");
    all.pop().unwrap()
}

// The data of the only option of a code in a response, as bytes.
fn option_bytes(msg: &[u8], code: EdnsOptionCode) -> Vec<u8> {
    let (_, options) = opt(msg);
    let mut all: Vec<_> = options.into_iter().filter(|(c, _)| *c == code).collect();
    assert_eq!(all.len(), 1, "{code:?}");
    all.pop().unwrap().1
}

// The info codes of the extended errors in a response.
fn info_codes(msg: &[u8]) -> Vec<ExtendedDnsErrorCode> {
    options(msg, EdnsOptionCode::EXTENDED_DNS_ERROR)
        .into_iter()
        .map(|e: ExtendedDnsError| e.info_code)
        .collect()
}

// A client configuration for a server, with options in its queries.
fn config(addr: SocketAddr, options: &[(EdnsOptionCode, &[u8])]) -> ClientConfig {
    ClientConfig::with_nameserver(addr).set_edns_options(
        options
            .iter()
            .map(|&(code, data)| EdnsOption { code, data }),
    )
}

// Checks the identifier of a server in a response to a query with the NSID
// option, simulating servers whose identifier is set (RFC 5001).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_nsid() {
    for (server, id) in [(BIND, "bind-interop"), (PDNS, "pdns-interop")] {
        let config = config(server.addr(), &[(EdnsOptionCode::NSID, b"")]);
        for (client, responses) in query(&config, &[("www.example.", Type::A)]) {
            // the response carries the identifier of the configuration
            let nsid = option_bytes(&responses[0], EdnsOptionCode::NSID);
            assert_eq!(nsid, id.as_bytes(), "{} {client}", server.name);
        }
    }
}

// Checks the extended errors of a refused query, simulating a query for a
// zone that BIND does not serve, and for one that it serves to no client
// (RFC 8914 sections 4.19 and 4.21).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_extended_errors() {
    let queries = [
        ("www.unserved.test.", Type::A),
        ("www.closed.test.", Type::A),
    ];

    for (client, responses) in query(&config(BIND.addr(), &[]), &queries) {
        // a zone that BIND does not serve: Not Authoritative, as recursion
        // is off
        let msg = &responses[0];
        assert_eq!(rcode(msg), RCode::REFUSED, "{client}");
        let codes = info_codes(msg);
        assert!(
            codes.contains(&ExtendedDnsErrorCode::NOT_AUTHORITATIVE),
            "{client}: {codes:?}"
        );

        // a zone that allows no query: Prohibited
        let msg = &responses[1];
        assert_eq!(rcode(msg), RCode::REFUSED, "{client}");
        let codes = info_codes(msg);
        assert!(
            codes.contains(&ExtendedDnsErrorCode::PROHIBITED),
            "{client}: {codes:?}"
        );
    }
}

// Checks that a client with cookies keeps its client cookie once a server
// has sent a server cookie, and that the server sends a server cookie of
// RFC 9018, over UDP with and without TCP to go on with and over TCP,
// simulating servers with cookies on that answer BADCOOKIE over UDP to a
// query without a server cookie (RFC 7873 section 5.3, RFC 9018 sections 3
// and 4).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_cookies() {
    let queries = [("www.example.", Type::A), ("www.example.", Type::A)];

    for server in [BIND, PDNS] {
        for strategy in [
            ProtocolStrategy::Udp,
            ProtocolStrategy::NoTcp,
            ProtocolStrategy::Tcp,
        ] {
            let config = config(server.addr(), &[])
                .set_protocol_strategy(strategy)
                .set_dns_cookies(true);
            for (client, responses) in query(&config, &queries) {
                let what = format!("{} {client} {strategy:?}", server.name);

                // both queries are answered, the first over UDP only after a
                // BADCOOKIE response, once the client sends it again with the
                // server cookie of that response
                let cookies: Vec<Cookie> = responses
                    .iter()
                    .map(|msg| {
                        assert_eq!(rcode(msg), RCode::NOERROR, "{what}");
                        option(msg, EdnsOptionCode::COOKIE)
                    })
                    .collect();

                // each answer carries a server cookie of version 1, three
                // reserved octets of zero, a timestamp and a hash
                for cookie in &cookies {
                    assert_eq!(cookie.server.len(), 16, "{what}");
                    assert_eq!(cookie.server[..4], [1, 0, 0, 0], "{what}");
                }

                // the second query sent the client cookie of the first again
                assert_eq!(cookies[0].client, cookies[1].client, "{what}");
            }
        }
    }
}

// Checks that a client with cookies gets every answer of a forwarder that
// sends the cookie of its server with a forwarded answer and no cookie with
// an answer from its cache, with every protocol strategy: without TCP the
// first answer from the cache comes to the query sent again after the query
// timeout. Simulates dnsmasq, which forwards only the first query of a name
// to BIND.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_cached_cookies() {
    for strategy in [
        ProtocolStrategy::Udp,
        ProtocolStrategy::NoTcp,
        ProtocolStrategy::Tcp,
    ] {
        let config = ClientConfig::with_nameserver(DNSMASQ.addr())
            .set_protocol_strategy(strategy)
            .set_dns_cookies(true);
        for &(client, runner) in CLIENTS {
            let what = format!("{client} {strategy:?}");

            // query three times a name that no client queried before
            let qname = format!("{client}-{strategy:?}.cache.example.").to_lowercase();
            let responses = runner(config.clone(), &[(qname.as_str(), Type::A); 3]);

            for (i, res) in responses.iter().enumerate() {
                // every query is answered
                let msg = res
                    .as_ref()
                    .unwrap_or_else(|e| panic!("{what} query {i}: {e}"));
                assert_eq!(rcode(msg), RCode::NOERROR, "{what} query {i}");
                assert_eq!(header(msg).an_count, 1, "{what} query {i}");

                // only the forwarded answer, the first, carries a cookie
                let cookies: Vec<Cookie> = options(msg, EdnsOptionCode::COOKIE);
                assert_eq!(cookies.len(), usize::from(i == 0), "{what} query {i}");
            }
        }
    }
}

// Checks the response to a query with a client cookie alone, over UDP and
// over TCP, simulating servers that answer BADCOOKIE over UDP alone (RFC
// 7873 section 5.2.3).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_badcookie() {
    let client_cookie = [0x5a; 8];
    let cases = [
        (ProtocolStrategy::Udp, RCode::BADCOOKIE),
        (ProtocolStrategy::Tcp, RCode::NOERROR),
    ];

    for server in [BIND, PDNS] {
        for (strategy, expected) in cases {
            let config = config(server.addr(), &[(EdnsOptionCode::COOKIE, &client_cookie)])
                .set_protocol_strategy(strategy);
            for (client, responses) in query(&config, &[("www.example.", Type::A)]) {
                let what = format!("{} {client} {strategy:?}", server.name);

                // the RCODE that the server chose, with the client cookie
                // copied and a server cookie of RFC 9018
                let msg = &responses[0];
                assert_eq!(rcode(msg), expected, "{what}");
                let cookie: Cookie = option(msg, EdnsOptionCode::COOKIE);
                assert_eq!(cookie.client, client_cookie, "{what}");
                assert_eq!(cookie.server.len(), 16, "{what}");
                assert_eq!(cookie.server[..4], [1, 0, 0, 0], "{what}");
            }
        }
    }
}

// Checks the CLIENT-SUBNET option that a server sends back, simulating a
// query with an IPv4 and an IPv6 subnet to a zone without answers tailored
// to a subnet (RFC 7871 section 7.2.1).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_client_subnet() {
    let subnets: [(IpAddr, u8); 2] = [
        ("192.0.2.0".parse().unwrap(), 24),
        ("2001:db8::".parse().unwrap(), 56),
    ];

    for server in [BIND, PDNS] {
        for (address, source) in subnets {
            let data = ClientSubnet::query_data(address, source).unwrap();
            let config = config(
                server.addr(),
                &[(EdnsOptionCode::EDNS_CLIENT_SUBNET, &data)],
            );
            for (client, responses) in query(&config, &[("www.example.", Type::A)]) {
                let what = format!("{} {client} {address}/{source}", server.name);

                // the family, source prefix length and address come back,
                // with a scope prefix length of zero
                let ecs: ClientSubnet = option(&responses[0], EdnsOptionCode::EDNS_CLIENT_SUBNET);
                assert_eq!(ecs.address, address, "{what}");
                assert_eq!(ecs.source_prefix_length, source, "{what}");
                assert_eq!(ecs.scope_prefix_length, 0, "{what}");
            }
        }
    }
}

// Checks the EXPIRE option of a secondary zone, simulating a secondary of
// BIND whose primary does not answer, with an SOA expire of two weeks (RFC
// 7314 section 3).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_expire() {
    let config = config(BIND.addr(), &[(EdnsOptionCode::EDNS_EXPIRE, b"")]);

    for (client, responses) in query(&config, &[("secondary.test.", Type::SOA)]) {
        // the time left before the zone expires is not above the SOA expire
        let expire: Expire = option(&responses[0], EdnsOptionCode::EDNS_EXPIRE);
        assert!(
            expire.expire > 0 && expire.expire <= 1209600,
            "{client}: {expire:?}"
        );
    }
}

// Checks the edns-tcp-keepalive option over TCP, simulating BIND with a
// tcp-advertised-timeout of 30 seconds (RFC 7828 section 3.3.2).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_tcp_keepalive() {
    let config = config(BIND.addr(), &[(EdnsOptionCode::EDNS_TCP_KEEPALIVE, b"")])
        .set_protocol_strategy(ProtocolStrategy::Tcp);

    for (client, responses) in query(&config, &[("www.example.", Type::A)]) {
        // the timeout comes back in units of 100 milliseconds
        let keepalive: TcpKeepalive = option(&responses[0], EdnsOptionCode::EDNS_TCP_KEEPALIVE);
        assert_eq!(keepalive.timeout, 300, "{client}");
    }
}

// Checks the response to a query of EDNS version 1, simulating servers of
// EDNS version 0 alone (RFC 6891 section 6.1.3).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_badvers() {
    let edns = EDns::On {
        version: 1,
        udp_payload_size: 1232,
    };

    for server in [BIND, PDNS] {
        let config = config(server.addr(), &[]).set_edns(edns);
        for (client, responses) in query(&config, &[("www.example.", Type::A)]) {
            // BADVERS, from the RCODE and its extension, with version 0
            let msg = &responses[0];
            assert_eq!(rcode(msg), RCode::BADVERS, "{} {client}", server.name);
            assert_eq!(opt(msg).0.version(), 0, "{} {client}", server.name);
        }
    }
}

// Checks the response to a query whose name a DNAME substitution makes
// longer than 255 octets, simulating servers with a DNAME of a long target
// (RFC 6672 section 2.2).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_yxdomain() {
    let qname = format!("{}.dname.example.", "b".repeat(63));

    for server in [BIND, PDNS] {
        for (client, responses) in query(&config(server.addr(), &[]), &[(&qname, Type::A)]) {
            // YXDOMAIN, which the RCODE of the header holds alone
            assert_eq!(
                rcode(&responses[0]),
                RCode::YXDOMAIN,
                "{} {client}",
                server.name
            );
        }
    }
}

// Checks how a client handles a truncated response, simulating servers
// whose answer of ten TXT records does not fit in a UDP payload of 512
// octets.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_truncated() {
    let edns = EDns::On {
        version: 0,
        udp_payload_size: 512,
    };

    for server in [BIND, PDNS] {
        // the client goes on over TCP and gets the whole answer
        let config = config(server.addr(), &[]).set_edns(edns);
        for (client, responses) in query(&config, &[("big.example.", Type::TXT)]) {
            let header = header(&responses[0]);
            assert!(!header.flags.truncated(), "{} {client}", server.name);
            assert_eq!(header.an_count, 10, "{} {client}", server.name);
        }

        // without TCP the truncated response is the response
        let config = config.set_protocol_strategy(ProtocolStrategy::NoTcp);
        for (client, responses) in query(&config, &[("big.example.", Type::TXT)]) {
            let truncated = header(&responses[0]).flags.truncated();
            assert!(truncated, "{} {client}", server.name);
        }
    }
}

// The addresses of the A records of multi.example.
const MULTI: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 10),
    Ipv4Addr::new(192, 0, 2, 11),
    Ipv4Addr::new(192, 0, 2, 12),
];

// Checks the record set of a name with three A records of differing TTLs,
// simulating servers that send the TTL of each record, as PowerDNS does with
// the lowest between the other two, or the TTL of the first for all, as BIND
// does. RFC 2181 section 5.2 asks to treat an RRset as if all its TTLs were
// the lowest.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset() {
    for (server, ttl) in [(BIND, 300), (PDNS, 100)] {
        let config = config(server.addr(), &[]);
        for (client, res) in rrsets::<A>(&config, "multi.example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));

            // the set has the name and class of the question, and the lowest
            // TTL that the server sent
            assert_eq!(rrset.name, "multi.example.", "{what}");
            assert_eq!(rrset.rclass, Class::IN, "{what}");
            assert_eq!(rrset.ttl, ttl, "{what}");

            // the set holds every address
            assert_eq!(addresses(&rrset), MULTI, "{what}");
        }
    }
}

// Checks the record set of a name at the start of a chain of two CNAME
// records, simulating servers that send the whole chain in the answer, with
// the names in the case of the question, as PowerDNS does, or in that of
// the zone, as BIND does (RFC 1034 section 3.6.2, RFC 4343).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset_cname() {
    for server in [BIND, PDNS] {
        let config = config(server.addr(), &[]);
        for (client, res) in rrsets::<A>(&config, "ALIAS.Example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));

            // the set is that of the end of the chain, whatever the case of
            // its name
            assert_eq!(rrset.name, "multi.example.", "{what}");
            assert_eq!(addresses(&rrset), MULTI, "{what}");
        }
    }
}

// Checks the names in the data of MX and SOA records, simulating servers
// that compress them against the question name, as BIND and PowerDNS do
// (RFC 1035 section 4.1.4).
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset_compressed() {
    for server in [BIND, PDNS] {
        let config = config(server.addr(), &[]);

        // the exchange of the MX record
        for (client, res) in rrsets::<Mx>(&config, "example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(rrset.rdata.len(), 1, "{what}");
            assert_eq!(rrset.rdata[0].preference, 10, "{what}");
            assert_eq!(rrset.rdata[0].exchange, "mail.example.", "{what}");
        }

        // the names and numbers of the SOA record
        for (client, res) in rrsets::<Soa>(&config, "example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(rrset.rdata.len(), 1, "{what}");
            let soa = &rrset.rdata[0];
            assert_eq!(soa.mname, "ns.example.", "{what}");
            assert_eq!(soa.rname, "hostmaster.example.", "{what}");
            let numbers = [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum];
            assert_eq!(numbers, [1, 7200, 3600, 1_209_600, 300], "{what}");
        }
    }
}

// Checks the record set of a name in class CH, simulating servers that
// answer the TXT record of id.server. in that class with their server-id.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset_class() {
    for (server, id) in [(BIND, "bind-interop"), (PDNS, "pdns-interop")] {
        let config = config(server.addr(), &[]);
        for (client, res) in rrsets::<Txt>(&config, "id.server.", Class::CH) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));

            // the set is of class CH and holds the server-id
            assert_eq!(rrset.rclass, Class::CH, "{what}");
            let strings: Vec<&[u8]> = rrset
                .rdata
                .iter()
                .flat_map(|t| &t.strings)
                .map(Vec::as_slice)
                .collect();
            assert_eq!(strings, [id.as_bytes()], "{what}");
        }
    }
}

// Checks the errors of a query for a record set, simulating servers that
// answer a name that does not exist, a name without A records, and a name
// in a zone that they do not serve.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset_errors() {
    let cases = [
        ("nx.example.", kind::NXDOMAIN),
        ("example.", kind::NO_ANSWER),
        ("www.other.test.", kind::REFUSED),
    ];

    for server in [BIND, PDNS] {
        let config = config(server.addr(), &[]);
        for (qname, expected) in cases {
            for (client, res) in rrsets::<A>(&config, qname, Class::IN) {
                // the query fails with the error of the response
                let what = format!("{} {client} {qname}", server.name);
                assert!(
                    matches!(res, Err(ref e) if e.kind() == expected),
                    "{what}: {res:?}"
                );
            }
        }
    }
}

// Checks the record set of an answer of ten TXT records, simulating servers
// whose answer does not fit in a UDP payload of 512 octets.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrset_truncated() {
    let edns = EDns::On {
        version: 0,
        udp_payload_size: 512,
    };

    for server in [BIND, PDNS] {
        // the client goes on over TCP, and the set holds the ten records
        let config = config(server.addr(), &[]).set_edns(edns);
        for (client, res) in rrsets::<Txt>(&config, "big.example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            let rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));
            let mut prefixes: Vec<Vec<u8>> =
                rrset.rdata.iter().map(|t| t.text()[..2].to_vec()).collect();
            prefixes.sort();
            let expected: Vec<Vec<u8>> = (0..10).map(|i| format!("{i:02}").into_bytes()).collect();
            assert_eq!(prefixes, expected, "{what}");
        }

        // without TCP the query fails, since the answer is cut
        let config = config.set_protocol_strategy(ProtocolStrategy::NoTcp);
        for (client, res) in rrsets::<Txt>(&config, "big.example.", Class::IN) {
            let what = format!("{} {client}", server.name);
            assert!(
                matches!(res, Err(ref e) if e.kind() == kind::MESSAGE_TRUNCATED),
                "{what}: {res:?}"
            );
        }
    }
}
