use super::{BIND, config, query, rrsets};
use rsdns::{
    errors::{ErrorKind, kind},
    message::{RecordsSection, reader::MessageReader},
    names::Name,
    records::{Class, Type, data::*},
};
use std::net::{Ipv4Addr, Ipv6Addr};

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

// Checks with every client that reading the record set of a name fails with
// an error of the kind.
fn check_error<D: RData>(qname: &str, expected: ErrorKind) {
    for (client, res) in rrsets::<D>(&config(BIND.addr(), &[]), qname, Class::IN) {
        let what = format!("{client} {qname} {}", D::RTYPE);
        assert!(
            matches!(res, Err(ref e) if e.kind() == expected),
            "{what}: {res:?}"
        );
    }
}

// Checks with every client the data of the records of a type in a section
// of the response to a query with the DO flag, which makes the server send
// DNSSEC records (RFC 3225).
fn check_dnssec<D: RData>(qname: &str, qtype: Type, section: RecordsSection, mut expected: Vec<D>) {
    expected.sort();
    let config = config(BIND.addr(), &[]).set_dnssec_ok(true);
    for (client, responses) in query(&config, &[(qname, qtype)]) {
        let mut mr = MessageReader::new(&responses[0]).unwrap();
        mr.header().unwrap();
        mr.seek(section).unwrap();
        let mut data = Vec::new();
        while mr.has_records() {
            let marker = mr.record_marker().unwrap();
            if marker.section() != section {
                break;
            }
            if marker.rtype() == D::RTYPE {
                data.push(mr.record_data::<D>(&marker).unwrap());
            } else {
                mr.skip_record_data(&marker).unwrap();
            }
        }
        data.sort();
        assert_eq!(data, expected, "{client} {qname} {}", D::RTYPE);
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

// The octets of data written in hexadecimal digits, with dots between
// them as the zone may write them.
fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(|&c| c != b'.')
        .map(|c| char::from(c).to_digit(16).unwrap() as u8)
        .collect();
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

// The octets of data written in base64 (RFC 4648 section 4), as a zone
// writes keys, signatures and certificates.
fn b64(s: &str) -> Vec<u8> {
    decode(
        s,
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
    )
}

// The octets of data written in base32hex without padding (RFC 4648
// section 7), as a zone writes the next hashed owner name of an NSEC3
// record.
fn b32hex(s: &str) -> Vec<u8> {
    decode(s, b"0123456789ABCDEFGHIJKLMNOPQRSTUV")
}

// The octets of data written with the digits of an alphabet of 32 or 64,
// each digit standing for 5 or 6 bits, the most significant first, up to
// the padding.
fn decode(s: &str, alphabet: &[u8]) -> Vec<u8> {
    let width = alphabet.len().trailing_zeros();
    let (mut octets, mut bits, mut len) = (Vec::new(), 0u32, 0);
    for c in s.bytes().take_while(|&c| c != b'=') {
        let digit = alphabet.iter().position(|&a| a == c).unwrap() as u32;
        bits = (bits << width | digit) & 0xffff;
        len += width;
        if len >= 8 {
            len -= 8;
            octets.push((bits >> len) as u8);
        }
    }
    octets
}

// The seconds since 1970 of a time of a SIG or RRSIG record that a zone
// writes as YYYYMMDDHHmmSS in UTC (RFC 4034 section 3.2).
fn time(s: &str) -> u32 {
    let n = |i: usize, len: usize| s[i..i + len].parse::<i64>().unwrap();
    let (year, month) = match n(4, 2) {
        m @ 1..=2 => (n(0, 4) - 1, m + 9),
        m => (n(0, 4), m - 3),
    };
    let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5 + n(6, 2)
        - 1
        - 719_468;
    u32::try_from(days * 86_400 + n(8, 2) * 3_600 + n(10, 2) * 60 + n(12, 2)).unwrap()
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

// Checks the data of the types of RFC 1183, simulating a server that sends
// names of the root, strings of digits and an ISDN record with and without
// its subaddress.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc1183() {
    // AFSDB, one of them with the root as its host
    let afsdb = |subtype, hostname| Afsdb {
        subtype,
        hostname: name(hostname),
    };
    let expected = vec![afsdb(1, "afs.types.test."), afsdb(65535, ".")];
    check("afsdb.types.test.", expected);

    // RP, one of them with the root as both its names
    let rp = |mbox_dname, txt_dname| Rp {
        mbox_dname: name(mbox_dname),
        txt_dname: name(txt_dname),
    };
    let expected = vec![rp("mbox.types.test.", "txt.types.test."), rp(".", ".")];
    check("rp.types.test.", expected);

    // X25
    let psdn_address = b"311061700956".to_vec();
    check("x25.types.test.", vec![X25 { psdn_address }]);

    // ISDN, with and without its subaddress
    let isdn = |sa: Option<&[u8]>| Isdn {
        isdn_address: b"150862028003217".to_vec(),
        sa: sa.map(<[u8]>::to_vec),
    };
    check("isdn.types.test.", vec![isdn(Some(b"004")), isdn(None)]);

    // RT
    let rt = Rt {
        preference: 10,
        intermediate_host: name("relay.types.test."),
    };
    check("rt.types.test.", vec![rt]);
}

// Checks the data of NSAP and NSAP-PTR records (RFC 1706, RFC 1348),
// simulating a server that sends an NSAP address of 20 octets and one of
// 30.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_nsap() {
    // NSAP, of 20 octets and of 30
    let address = hex("47.0005.80.005a00.0000.0001.e133.ffffff000162.00");
    check("nsap.types.test.", vec![Nsap { address }]);
    let address = hex(&"ab".repeat(30));
    check("nsap-long.types.test.", vec![Nsap { address }]);

    // NSAP-PTR
    let owner = name("host.types.test.");
    check("nsap-ptr.types.test.", vec![NsapPtr { owner }]);
}

// Checks the data of GPOS records (RFC 1712), simulating a server that
// sends coordinates and strings with escaped octets.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_gpos() {
    let gpos = |latitude: &[u8], longitude: &[u8], altitude: &[u8]| Gpos {
        latitude: latitude.to_vec(),
        longitude: longitude.to_vec(),
        altitude: altitude.to_vec(),
    };

    // the coordinates of a point, and strings with quotes, a backslash and
    // an escaped octet
    let expected = vec![
        gpos(b"-32.6882", b"116.8652", b"10.0"),
        gpos(b"\"1\"", b"2\\", b"\x1b3"),
    ];
    check("gpos.types.test.", expected);
}

// Checks the data of LOC records (RFC 1876), simulating a server that
// sends coordinates of both hemispheres, the highest altitude, and sizes
// and precisions from zero to the largest, and the error of reading a LOC
// record of version 1, whose data the RFC leaves undefined.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_loc() {
    // the latitude and longitude of 2^31 stand for the equator and the
    // prime meridian, in thousandths of a second of arc; the altitude of
    // 10000000 for the reference spheroid, in centimeters from 100000 m
    // below it; a size or precision of 0xBE for B * 10^E centimeters
    const ZERO: u32 = 1 << 31;
    let loc = |size, horizontal_precision, vertical_precision, latitude, longitude, altitude| Loc {
        size,
        horizontal_precision,
        vertical_precision,
        latitude,
        longitude,
        altitude,
    };
    let expected = vec![
        // 51 28 38.000 N 0 0 5.300 W 46.00m 1m 10000m 10m
        loc(
            0x12,
            0x16,
            0x13,
            ZERO + (51 * 3600 + 28 * 60 + 38) * 1000,
            ZERO - 5300,
            10_000_000 + 4600,
        ),
        // 33 51 25.512 S 151 12 54.000 E -10.50m 0.10m 0.00m 90000000m
        loc(
            0x11,
            0x00,
            0x99,
            ZERO - ((33 * 3600 + 51 * 60 + 25) * 1000 + 512),
            ZERO + (151 * 3600 + 12 * 60 + 54) * 1000,
            10_000_000 - 1050,
        ),
        // 0 0 0.000 N 180 0 0.000 E 42849672.95m 0m 0m 0m
        loc(0, 0, 0, ZERO, ZERO + 180 * 3600 * 1000, u32::MAX),
    ];
    check("loc.types.test.", expected);

    // version 1, which the server sends as the zone holds it, in the
    // generic form of RFC 3597
    check_error::<Loc>("loc-v1.types.test.", kind::BAD_RECORD_DATA);
}

// Checks the data of the types of RFC 2163, RFC 2230, RFC 2782 and RFC 3596,
// which hold numbers, names and addresses, simulating a server that sends
// an IPv4-mapped IPv6 address.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_px_kx_srv_aaaa() {
    // PX
    let px = Px {
        preference: 10,
        map822: name("map822.types.test."),
        mapx400: name("mapx400.types.test."),
    };
    check("px.types.test.", vec![px]);

    // KX
    let kx = Kx {
        preference: 10,
        exchanger: name("kx.types.test."),
    };
    check("kx.types.test.", vec![kx]);

    // SRV
    let srv = Srv {
        priority: 10,
        weight: 60,
        port: 5060,
        target: name("sip.types.test."),
    };
    check("srv.types.test.", vec![srv]);

    // AAAA, one of them an IPv4-mapped address
    let aaaa = |address: &str| Aaaa {
        address: address.parse().unwrap(),
    };
    check(
        "aaaa.types.test.",
        vec![aaaa("2001:db8::1"), aaaa("::ffff:192.0.2.1")],
    );
}

// Checks the data of A6 records (RFC 2874), simulating a server that sends
// prefix lengths of 0, 28, 64 and 128: a suffix of the whole address and no
// prefix name, a suffix whose first octet holds bits of the prefix, and no
// suffix at all.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_a6() {
    let a6 = |prefix_len, address_suffix: &str, prefix_name: Option<&str>| A6 {
        prefix_len,
        address_suffix: address_suffix.parse::<Ipv6Addr>().unwrap(),
        prefix_name: prefix_name.map(name),
    };

    // the prefix length 0: the whole address, and no prefix name
    check("a6-0.types.test.", vec![a6(0, "2001:db8::1", None)]);

    // the prefix length 28: a suffix of 13 octets, whose first octet holds
    // 4 bits of the prefix
    let expected = vec![a6(28, "0:1:ca00::", Some("C.NET.ALPHA-TLA.ORG."))];
    check("a6-28.types.test.", expected);

    // the prefix length 64: a suffix of 8 octets
    let expected = vec![a6(64, "::1:2:3:4", Some("prefix.types.test."))];
    check("a6.types.test.", expected);

    // the prefix length 128: no suffix
    check(
        "a6-128.types.test.",
        vec![a6(128, "::", Some("prefix.types.test."))],
    );
}

// Checks the data of APL records (RFC 3123), simulating a server that
// sends negated items, prefixes of IPv4 and IPv6 whose trailing zero octets
// it leaves out, a record without items, and an item of an address family
// that the RFC does not define.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_apl() {
    let item = |negation, prefix, address| AplItem {
        negation,
        prefix,
        address,
    };
    let v4 = |a: &str| AplAddress::Ipv4(a.parse().unwrap());
    let v6 = |a: &str| AplAddress::Ipv6(a.parse().unwrap());

    // 1:192.168.32.0/21 !1:192.168.38.0/28, and
    // 2:2001:db8::/32 !2:ff00::/8 1:0.0.0.0/0
    let expected = vec![
        Apl {
            items: vec![
                item(false, 21, v4("192.168.32.0")),
                item(true, 28, v4("192.168.38.0")),
            ],
        },
        Apl {
            items: vec![
                item(false, 32, v6("2001:db8::")),
                item(true, 8, v6("ff00::")),
                item(false, 0, v4("0.0.0.0")),
            ],
        },
    ];
    check("apl.types.test.", expected);

    // no items
    check("apl-empty.types.test.", vec![Apl { items: Vec::new() }]);

    // the generic form 0001 15 03 c0a820, 0003 08 82 abcd,
    // 0002 20 04 20010db8, 0001 00 80: an item of family 3 between items of
    // IPv4 and IPv6
    let other = AplAddress::Other {
        family: 3,
        data: vec![0xab, 0xcd],
    };
    let items = vec![
        item(false, 21, v4("192.168.32.0")),
        item(true, 8, other),
        item(false, 32, v6("2001:db8::")),
        item(true, 0, v4("0.0.0.0")),
    ];
    check("apl-other.types.test.", vec![Apl { items }]);
}

// Checks the data of NAPTR records (RFC 3403), simulating a server that
// sends an empty regexp with a replacement, and a regexp with the root as
// its replacement.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_naptr() {
    let naptr = |preference, flags: &[u8], services: &[u8], regexp: &[u8], replacement| Naptr {
        order: 100,
        preference,
        flags: flags.to_vec(),
        services: services.to_vec(),
        regexp: regexp.to_vec(),
        replacement: name(replacement),
    };

    // a record that replaces the name, and one that rewrites it with a
    // regexp
    let expected = vec![
        naptr(10, b"S", b"SIP+D2U", b"", "_sip._udp.types.test."),
        naptr(20, b"u", b"E2U+sip", b"!^.*$!sip:info@example.com!", "."),
    ];
    check("naptr.types.test.", expected);
}

// Checks the data of DNSKEY, DS and NSEC records (RFC 4034) and of CDS and
// CDNSKEY records (RFC 7344), simulating a server that sends an algorithm
// and a digest type that IANA does not assign, a digest and a key of one
// octet, and type bitmaps of several windows.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc4034() {
    // DNSKEY of ECDSA P-256 and of RSA/SHA-256
    let dnskey = |flags: u16, algorithm: u8, key| Dnskey {
        flags: flags.into(),
        protocol: 3,
        algorithm: algorithm.into(),
        public_key: b64(key),
    };
    let expected = vec![
        dnskey(
            257,
            13,
            "oO+c4eLISIC5rkTdKklakr5lsy8nzluovqdZmQsKLbcyUV39JztY9XGbz3n6cZ68dafnzM2gkeDSBoBe6rrOxg==",
        ),
        dnskey(
            256,
            8,
            "Dk8i6rGfLoT3cfQhTHojmUMYU8uGCX1QMWkQoik+ih+TWEzUQim6AU/STm6Y9yLAVlODyJvNqFfGH9gOjgmbTitQOwd2dgT0XufCrFhgNvO2nNMTbIKd9K0qeKE1E6XztClaFv9/E2YkrEadOwAkc4wJEQX0Sm24f7CYxs4RWNP8IJiQat+kWW0J9d+NqdDRpGuDjywPzoaTQ6AsVC9sgW7/Oq4E6WhVL30wOqGXTSZbDVxphhGmqLpTV24ZG1Idhvw1ZkbI9f2ludzPEhNcTrdwl3m6Y7DEujlyYbJebAoNPGGXpP4VnMlTR8Dts7YC5EXlD9ZsOqmXGyj2Uh9ce6oKC8M=",
        ),
    ];
    check("dnskey.types.test.", expected);

    // CDNSKEY, one of them of the algorithm 0 with a key of one octet
    let cdnskey = |flags: u16, algorithm: u8, key| Cdnskey {
        flags: flags.into(),
        protocol: 3,
        algorithm: algorithm.into(),
        public_key: b64(key),
    };
    let expected = vec![
        cdnskey(
            257,
            13,
            "33ZGFURdknfeoL5XsLCEqxBNu2T98T0lZFFJRxqxKRhMWoYdl/OPa/GQH0eT1RcBsbgkZt0o2RCRZWRYZykvBQ==",
        ),
        cdnskey(0, 0, "AA=="),
    ];
    check("cdnskey.types.test.", expected);

    // DS, one of them of an algorithm and a digest type that IANA does not
    // assign
    let ds = |key_tag, algorithm: u8, digest_type: u8, digest| Ds {
        key_tag,
        algorithm: algorithm.into(),
        digest_type: digest_type.into(),
        digest: hex(digest),
    };
    let expected = vec![
        ds(
            2371,
            13,
            2,
            "789B34CAF54F2E220ACD941E71B88D5836866D0D858B63549E94BE2CACC67F5B",
        ),
        ds(
            65535,
            200,
            200,
            "7EF28F2D9903959F63D3D893DCE752779C84162917EC8FF1AF4A6422D367E18D5EB6DFA465A5331F758E793EA95A94EB0D15B62A92A709A593A44ED2279662E3",
        ),
    ];
    check("ds.types.test.", expected);

    // CDS, one of them with a digest of one octet
    let cds = |key_tag, algorithm: u8, digest_type: u8, digest| Cds {
        key_tag,
        algorithm: algorithm.into(),
        digest_type: digest_type.into(),
        digest: hex(digest),
    };
    let expected = vec![
        cds(
            2371,
            13,
            2,
            "0195D9212FAD56661F1F2147DF4535A6AD8D443C240250168BD99BB74EB9E97E",
        ),
        cds(0, 0, 0, "00"),
    ];
    check("cds.types.test.", expected);

    // NSEC, with types in the windows 0 and 4, and with one type
    let nsec = |next_domain_name, types| Nsec {
        next_domain_name: name(next_domain_name),
        types,
    };
    let types = vec![
        Type::A,
        Type::NS,
        Type::SOA,
        Type::MX,
        Type::TXT,
        Type::AAAA,
        Type::RRSIG,
        Type::NSEC,
        Type::DNSKEY,
        Type::from(1234),
    ];
    check("nsec.types.test.", vec![nsec("nsec2.types.test.", types)]);
    check(
        "nsec2.types.test.",
        vec![nsec("types.test.", vec![Type::TXT])],
    );
}

// Checks the data of RRSIG records (RFC 4034), simulating a server that
// sends the signature of an answer to a query with the DO flag.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rrsig() {
    // the signature of the A record of a.signed.test. by the key 51073 of
    // the zone
    let rrsig = Rrsig {
        type_covered: Type::A,
        algorithm: 13.into(),
        labels: 3,
        original_ttl: 3600,
        signature_expiration: time("20561201000000"),
        signature_inception: time("20261201000000"),
        key_tag: 51073,
        signer_name: name("signed.test."),
        signature: b64(
            "lGwW+FYHszeD0lUKbG9/fSwyVW3lGEjjfUJsbOQV8i1HtW3pT0hgqQVSqQKCzlL30zlhKMzLeBX0x45hVqf/1g==",
        ),
    };

    // the RRSIG record in the answer section, next to the A record
    check_dnssec(
        "a.signed.test.",
        Type::A,
        RecordsSection::Answer,
        vec![rrsig],
    );
}

// Checks the data of NSEC3 and NSEC3PARAM records (RFC 5155), simulating a
// server that sends the NSEC3 records of the denial of a name to a query
// with the DO flag, and NSEC3PARAM records with and without a salt.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc5155() {
    // NSEC3PARAM, one of them without a salt, written "-"
    let nsec3param = |flags: u8, iterations, salt| Nsec3param {
        hash_algorithm: 1.into(),
        flags: flags.into(),
        iterations,
        salt,
    };
    let expected = vec![
        nsec3param(0, 0, Vec::new()),
        nsec3param(1, 10, hex("AABBCCDD")),
    ];
    check("nsec3param.types.test.", expected);

    // the two NSEC3 records of the zone signed.test, which cover every name
    let nsec3 = |next, types| Nsec3 {
        hash_algorithm: 1.into(),
        flags: 0.into(),
        iterations: 0,
        salt: hex("AABBCCDD"),
        next_hashed_owner_name: b32hex(next),
        types,
    };
    let expected = vec![
        nsec3(
            "LNU59RGTR5A135MBHNF920BQLHAKP56T",
            vec![Type::A, Type::RRSIG, Type::from(1234)],
        ),
        nsec3(
            "BKRM7Q4OH6LEKTPPS6INEF2ID6G8AAMU",
            vec![
                Type::NS,
                Type::SOA,
                Type::RRSIG,
                Type::DNSKEY,
                Type::NSEC3PARAM,
            ],
        ),
    ];
    check_dnssec(
        "nx.signed.test.",
        Type::A,
        RecordsSection::Authority,
        expected,
    );
}

// Checks the data of KEY, SIG and NXT records (RFC 2535) and of DLV records
// (RFC 4431), simulating a server that sends a KEY without a key, a SIG of
// a type without a mnemonic, and an NXT whose bitmap ends at the type 127.
#[test]
#[ignore = "needs the servers of tests/interop/run.sh"]
fn test_rfc2535() {
    // KEY, one of them with the flags 0xC000 of no key, and no key
    let key = |flags: u16, public_key| Key {
        flags: flags.into(),
        protocol: 3,
        algorithm: 13.into(),
        public_key,
    };
    let expected = vec![
        key(
            256,
            b64(
                "0JczpUL640RebzHJcsKDjDIdveABHazz/dtZVtZPso6U/NXI1VNXM2jlT7O7GeoEudplwZtIAcVGQzCplRr9Hw==",
            ),
        ),
        key(49152, Vec::new()),
    ];
    check("key.types.test.", expected);

    // SIG, one of them of a type without a mnemonic
    let sig = |type_covered, algorithm: u8, labels, original_ttl, key_tag, signature| Sig {
        type_covered,
        algorithm: algorithm.into(),
        labels,
        original_ttl,
        signature_expiration: time("20270101000000"),
        signature_inception: time("20261201000000"),
        key_tag,
        signer_name: name("types.test."),
        signature: b64(signature),
    };
    let expected = vec![sig(
        Type::A,
        15,
        2,
        3600,
        12345,
        "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
    )];
    check("sig.types.test.", expected);
    let expected = vec![sig(Type::from(65000), 13, 3, 300, 54321, "AQID")];
    check("sig-unknown.types.test.", expected);

    // NXT, one of them with the type 127, the last of its bitmap
    let nxt = |next_domain_name, types| Nxt {
        next_domain_name: name(next_domain_name),
        types,
    };
    let types = vec![Type::A, Type::MX, Type::SIG, Type::NXT];
    check("nxt.types.test.", vec![nxt("rt.types.test.", types)]);
    let types = vec![Type::NS, Type::SOA, Type::NXT, Type::from(127)];
    check("nxt-unknown.types.test.", vec![nxt("types.test.", types)]);

    // DLV
    let dlv = Dlv {
        key_tag: 12345,
        algorithm: 13.into(),
        digest_type: 2.into(),
        digest: hex("0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"),
    };
    check("dlv.types.test.", vec![dlv]);
}
