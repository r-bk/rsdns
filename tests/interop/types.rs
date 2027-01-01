use super::{BIND, config, rrsets};
use rsdns::{
    names::Name,
    records::{Class, data::*},
};
use std::net::Ipv4Addr;

// Checks with every client that the record set of a name holds the data of
// the records that the zone gives the name, in any order.
fn check<D: RData>(qname: &str, mut expected: Vec<D>) {
    expected.sort();
    for (client, res) in rrsets::<D>(&config(BIND.addr(), &[]), qname, Class::IN) {
        let what = format!("{client} {qname} {}", D::RTYPE);
        let mut rrset = res.unwrap_or_else(|e| panic!("{what}: {e}"));
        rrset.rdata.sort();
        assert_eq!(rrset.rdata, expected, "{what}");
    }
}

// A name in the presentation format of a zone file.
fn name(s: &str) -> Name {
    s.parse().unwrap()
}

// The character-strings of a record, each as the octets it holds.
fn strings(strings: &[&[u8]]) -> Vec<Vec<u8>> {
    strings.iter().map(|s| s.to_vec()).collect()
}

// The bitmap of a WKS record with the bits of the ports set (RFC 1035
// section 3.4.2): the first octet holds ports 0 to 7, the most significant
// bit first, up to the octet of the highest port.
fn ports(ports: &[u16]) -> Vec<u8> {
    let mut bitmap = vec![0; usize::from(ports.iter().max().unwrap() / 8) + 1];
    for &port in ports {
        bitmap[usize::from(port / 8)] |= 0x80 >> (port % 8);
    }
    bitmap
}

// Checks the data of the types of RFC 1035 that hold names alone,
// simulating a server that sends them, the names in the data compressed.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc1035_names() {
    // NS, CNAME and PTR
    let nsdname = name("ns.types.test.");
    check("types.test.", vec![Ns { nsdname }]);
    let cname = name("target.types.test.");
    check("cname.types.test.", vec![Cname { cname }]);
    let ptrdname = name("host.types.test.");
    check("ptr.types.test.", vec![Ptr { ptrdname }]);

    // a PTR whose name holds a dot, a space and a backslash in its first
    // label
    let ptrdname = name("\\(a\\)\\.b\\032c\\\\.types.test.");
    check("ptr-escape.types.test.", vec![Ptr { ptrdname }]);

    // MB, MG and MR, experimental types of RFC 1035
    let madname = name("madname.types.test.");
    check("mb.types.test.", vec![Mb { madname }]);
    let mgmname = name("mgmname.types.test.");
    check("mg.types.test.", vec![Mg { mgmname }]);
    let newname = name("newname.types.test.");
    check("mr.types.test.", vec![Mr { newname }]);

    // MD and MF, obsolete types of RFC 1035, from a secondary zone
    let madname = name("madname.types.test.");
    check("md.obsolete.test.", vec![Md { madname }]);
    let madname = name("madname.types.test.");
    check("mf.obsolete.test.", vec![Mf { madname }]);
}

// Checks the data of the types of RFC 1035 that hold numbers and names,
// simulating a server that sends them, the names in the data compressed.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc1035_fields() {
    // A
    let a = |address: [u8; 4]| A {
        address: Ipv4Addr::from(address),
    };
    check(
        "a.types.test.",
        vec![a([192, 0, 2, 1]), a([198, 51, 100, 255])],
    );

    // SOA
    let soa = Soa {
        mname: name("ns.types.test."),
        rname: name("hostmaster.types.test."),
        serial: 2026123001,
        refresh: 7200,
        retry: 3600,
        expire: 1209600,
        minimum: 300,
    };
    check("types.test.", vec![soa]);

    // MX, one of them with the root as its exchange
    let mx = |preference, exchange| Mx {
        preference,
        exchange: name(exchange),
    };
    check(
        "mx.types.test.",
        vec![mx(10, "mail.types.test."), mx(0, ".")],
    );

    // MINFO
    let minfo = Minfo {
        rmailbx: name("rmailbx.types.test."),
        emailbx: name("emailbx.types.test."),
    };
    check("minfo.types.test.", vec![minfo]);

    // WKS of TCP, protocol 6, with four ports
    let wks = Wks {
        address: Ipv4Addr::new(192, 0, 2, 1),
        protocol: 6,
        bitmap: ports(&[21, 25, 80, 443]),
    };
    check("wks.types.test.", vec![wks]);
}

// Checks the data of the types of RFC 1035 that hold character-strings or
// octets alone, simulating a server that sends escaped octets, empty
// strings and empty data.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc1035_strings() {
    // HINFO, with a quote and a line feed
    let hinfo = Hinfo {
        cpu: b"x86\"64".to_vec(),
        os: b"Linux\n".to_vec(),
    };
    check("hinfo.types.test.", vec![hinfo]);

    // TXT, with escaped and control octets, an empty string and records of
    // several strings
    let txt = |s: &[&[u8]]| Txt {
        strings: strings(s),
    };
    let expected = vec![
        txt(&[b"v=spf1 -all"]),
        txt(&[b"a\"b\\c"]),
        txt(&[b"sp ace~\x1f\x00"]),
        txt(&[b"\x1b[2Jx\x7f"]),
        txt(&[b"caf\xc3\xa9"]),
        txt(&[b""]),
        txt(&[b"v=spf1 ip4:192.0.2.0/24 ", b"-all"]),
        txt(&[b"a", b"", b"b"]),
    ];
    check("txt.types.test.", expected);

    // NULL, with four octets and with none
    let anything = vec![0x01, 0x02, 0xfe, 0xff];
    check("null.types.test.", vec![Null { anything }]);
    let anything = Vec::new();
    check("null-empty.types.test.", vec![Null { anything }]);
}
