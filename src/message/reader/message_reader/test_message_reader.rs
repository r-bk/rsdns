use crate::{
    errors::kind,
    message::{RecordsSection, reader::*},
    names::Name,
    records::{Class, EdnsOption, EdnsOptionCode, RecordSet, Type, data::*},
};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

// ; <<>> ch4 0.6.0 git:34a0bcd <<>> --read bbc.com.json
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2099
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 8, ADDITIONAL: 12
//
// ;; QUESTION SECTION:
// ;bbc.com.                      IN     A
//
// ;; ANSWER SECTION:
// bbc.com.                300    IN     A      151.101.128.81
// bbc.com.                300    IN     A      151.101.192.81
// bbc.com.                300    IN     A      151.101.64.81
// bbc.com.                300    IN     A      151.101.0.81
//
// ;; AUTHORITY SECTION:
// bbc.com.                106241 IN     NS     ddns1.bbc.com.
// bbc.com.                106241 IN     NS     dns0.bbc.com.
// bbc.com.                106241 IN     NS     ddns0.bbc.com.
// bbc.com.                106241 IN     NS     ddns1.bbc.co.uk.
// bbc.com.                106241 IN     NS     dns1.bbc.co.uk.
// bbc.com.                106241 IN     NS     ddns0.bbc.co.uk.
// bbc.com.                106241 IN     NS     dns1.bbc.com.
// bbc.com.                106241 IN     NS     dns0.bbc.co.uk.
//
// ;; ADDITIONAL SECTION:
// dns0.bbc.co.uk.         106241 IN     A      198.51.44.9
// dns0.bbc.com.           106241 IN     A      198.51.44.73
// dns1.bbc.co.uk.         106241 IN     A      198.51.45.9
// dns1.bbc.com.           106241 IN     A      198.51.45.73
// ddns0.bbc.co.uk.        106241 IN     A      148.163.199.1
// ddns0.bbc.com.          106241 IN     A      148.163.199.129
// ddns1.bbc.co.uk.        106241 IN     A      148.163.199.65
// ddns1.bbc.com.          79756  IN     A      148.163.199.193
// dns0.bbc.co.uk.         169870 IN     AAAA   2620:4d:4000:6259:7:9:0:1
// dns1.bbc.co.uk.         169870 IN     AAAA   2a00:edc0:6259:7:9::2
// ddns0.bbc.co.uk.        169870 IN     AAAA   2607:f740:e04e::1
// ddns1.bbc.co.uk.        169870 IN     AAAA   2607:f740:e04e:4::1
#[rustfmt::skip]
const M0: [u8; 494] = [
    0x08, 0x33, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x08, 0x00, 0x0c, // |.3..........| 0
    0x03, 0x62, 0x62, 0x63, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, // |.bbc.com....| 12
    0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, // |..........,.| 24
    0x04, 0x97, 0x65, 0x80, 0x51, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, // |..e.Q.......| 36
    0x00, 0x01, 0x2c, 0x00, 0x04, 0x97, 0x65, 0xc0, 0x51, 0xc0, 0x0c, 0x00, // |..,...e.Q...| 48
    0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 0x97, 0x65, 0x40, // |......,...e@| 60
    0x51, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, // |Q.........,.| 72
    0x04, 0x97, 0x65, 0x00, 0x51, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, // |..e.Q.......| 84
    0x01, 0x9f, 0x01, 0x00, 0x08, 0x05, 0x64, 0x64, 0x6e, 0x73, 0x31, 0xc0, // |......ddns1.| 96
    0x0c, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, // |............| 108
    0x07, 0x04, 0x64, 0x6e, 0x73, 0x30, 0xc0, 0x0c, 0xc0, 0x0c, 0x00, 0x02, // |..dns0......| 120
    0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x08, 0x05, 0x64, 0x64, 0x6e, // |.........ddn| 132
    0x73, 0x30, 0xc0, 0x0c, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, // |s0..........| 144
    0x9f, 0x01, 0x00, 0x11, 0x05, 0x64, 0x64, 0x6e, 0x73, 0x31, 0x03, 0x62, // |.....ddns1.b| 156
    0x62, 0x63, 0x02, 0x63, 0x6f, 0x02, 0x75, 0x6b, 0x00, 0xc0, 0x0c, 0x00, // |bc.co.uk....| 168
    0x02, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x07, 0x04, 0x64, 0x6e, // |..........dn| 180
    0x73, 0x31, 0xc0, 0xa6, 0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, // |s1..........| 192
    0x9f, 0x01, 0x00, 0x08, 0x05, 0x64, 0x64, 0x6e, 0x73, 0x30, 0xc0, 0xa6, // |.....ddns0..| 204
    0xc0, 0x0c, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x07, // |............| 216
    0x04, 0x64, 0x6e, 0x73, 0x31, 0xc0, 0x0c, 0xc0, 0x0c, 0x00, 0x02, 0x00, // |.dns1.......| 228
    0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x07, 0x04, 0x64, 0x6e, 0x73, 0x30, // |........dns0| 240
    0xc0, 0xa6, 0xc0, 0xf7, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, // |............| 252
    0x00, 0x04, 0xc6, 0x33, 0x2c, 0x09, 0xc0, 0x79, 0x00, 0x01, 0x00, 0x01, // |...3,..y....| 264
    0x00, 0x01, 0x9f, 0x01, 0x00, 0x04, 0xc6, 0x33, 0x2c, 0x49, 0xc0, 0xbd, // |.......3,I..| 276
    0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x04, 0xc6, 0x33, // |...........3| 288
    0x2d, 0x09, 0xc0, 0xe4, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, // |-...........| 300
    0x00, 0x04, 0xc6, 0x33, 0x2d, 0x49, 0xc0, 0xd0, 0x00, 0x01, 0x00, 0x01, // |...3-I......| 312
    0x00, 0x01, 0x9f, 0x01, 0x00, 0x04, 0x94, 0xa3, 0xc7, 0x01, 0xc0, 0x8c, // |............| 324
    0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, 0x00, 0x04, 0x94, 0xa3, // |............| 336
    0xc7, 0x81, 0xc0, 0xa0, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x9f, 0x01, // |............| 348
    0x00, 0x04, 0x94, 0xa3, 0xc7, 0x41, 0xc0, 0x65, 0x00, 0x01, 0x00, 0x01, // |.....A.e....| 360
    0x00, 0x01, 0x37, 0x8c, 0x00, 0x04, 0x94, 0xa3, 0xc7, 0xc1, 0xc0, 0xf7, // |..7.........| 372
    0x00, 0x1c, 0x00, 0x01, 0x00, 0x02, 0x97, 0x8e, 0x00, 0x10, 0x26, 0x20, // |..........& | 384
    0x00, 0x4d, 0x40, 0x00, 0x62, 0x59, 0x00, 0x07, 0x00, 0x09, 0x00, 0x00, // |.M@.bY......| 396
    0x00, 0x01, 0xc0, 0xbd, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x02, 0x97, 0x8e, // |............| 408
    0x00, 0x10, 0x2a, 0x00, 0xed, 0xc0, 0x62, 0x59, 0x00, 0x07, 0x00, 0x09, // |..*...bY....| 420
    0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xc0, 0xd0, 0x00, 0x1c, 0x00, 0x01, // |............| 432
    0x00, 0x02, 0x97, 0x8e, 0x00, 0x10, 0x26, 0x07, 0xf7, 0x40, 0xe0, 0x4e, // |......&..@.N| 444
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xc0, 0xa0, // |............| 456
    0x00, 0x1c, 0x00, 0x01, 0x00, 0x02, 0x97, 0x8e, 0x00, 0x10, 0x26, 0x07, // |..........&.| 468
    0xf7, 0x40, 0xe0, 0x4e, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |.@.N........| 480
    0x00, 0x01, /*                                                       */ // |..| 492
];

// ; <<>> ch4 0.7.0 <<>> --read cnn.ch4
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 30724
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;cnn.com.                      IN     A
//
// ;; ANSWER SECTION:
// cnn.com.                51     IN     A      151.101.129.67
// cnn.com.                51     IN     A      151.101.65.67
// cnn.com.                51     IN     A      151.101.1.67
// cnn.com.                51     IN     A      151.101.193.67
//
// ;; Query time: 358.084us
// ;; SERVER: 127.0.0.53:53
// ;; MSG SIZE rcvd: 89
#[rustfmt::skip]
const M1: [u8; 89] = [
    0x78, 0x04, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // |x...........| 0
    0x03, 0x63, 0x6e, 0x6e, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, // |.cnn.com....| 12
    0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x33, 0x00, // |..........3.| 24
    0x04, 0x97, 0x65, 0x81, 0x43, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, // |..e.C.......| 36
    0x00, 0x00, 0x33, 0x00, 0x04, 0x97, 0x65, 0x41, 0x43, 0xc0, 0x0c, 0x00, // |..3...eAC...| 48
    0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x33, 0x00, 0x04, 0x97, 0x65, 0x01, // |......3...e.| 60
    0x43, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x33, 0x00, // |C.........3.| 72
    0x04, 0x97, 0x65, 0xc1, 0x43, /*                                     */ // |..e.C| 84
];

// ; <<>> SRV query for _sip._tcp.example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;_sip._tcp.example.com.        IN     SRV
//
// ;; ANSWER SECTION:
// _sip._tcp.example.com.  300    IN     SRV    10 60 5060 sipserver.example.com.
// _sip._tcp.example.com.  300    IN     SRV    20 10 5060 backup.example.com.
#[rustfmt::skip]
const M2: [u8; 96] = [
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    0x04, 0x5f, 0x73, 0x69, 0x70, 0x04, 0x5f, 0x74, 0x63, 0x70, 0x07, 0x65, // |._sip._tcp.e| 12
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, // |xample.com..| 24
    0x21, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x01, // |!.....!.....| 36
    0x2c, 0x00, 0x12, 0x00, 0x0a, 0x00, 0x3c, 0x13, 0xc4, 0x09, 0x73, 0x69, // |,.....<...si| 48
    0x70, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0xc0, 0x16, 0xc0, 0x0c, 0x00, // |pserver.....| 60
    0x21, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0f, 0x00, 0x14, 0x00, // |!.....,.....| 72
    0x0a, 0x13, 0xc4, 0x06, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0xc0, 0x16, // |....backup..| 84
];

// ; <<>> CAA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     CAA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     CAA    0 issue "letsencrypt.org"
// example.com.            300    IN     CAA    128 iodef "mailto:security@example.com"
// example.com.            300    IN     CAA    0 issuewild "letsencrypt.org"
#[rustfmt::skip]
const M3: [u8; 147] = [
    // Header (id=0x1234, qdcount=1, ancount=3)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. CAA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x01, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=257, class=1, ttl=300, rdlen=22
    0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x16, // |.........,..| 29
    // Answer 1 RDATA: flags=0, tag_len=5, "issue", "letsencrypt.org"
    0x00, 0x05, 0x69, 0x73, 0x73, 0x75, 0x65, 0x6c, 0x65, 0x74, 0x73, 0x65, // |..issueletse| 41
    0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x2e, 0x6f, 0x72, 0x67,             // |ncrypt.org|   53
    // Answer 2 header: ptr->12, type=257, class=1, ttl=300, rdlen=34
    0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x22, // |.........,."| 63
    // Answer 2 RDATA: flags=0x80, tag_len=5, "iodef", "mailto:security@example.com"
    0x80, 0x05, 0x69, 0x6f, 0x64, 0x65, 0x66, 0x6d, 0x61, 0x69, 0x6c, 0x74, // |..iodefmailt| 75
    0x6f, 0x3a, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x40, 0x65, // |o:security@e| 87
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,             // |xample.com|   99
    // Answer 3 header: ptr->12, type=257, class=1, ttl=300, rdlen=26
    0xc0, 0x0c, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1a, // |.........,..| 109
    // Answer 3 RDATA: flags=0, tag_len=9, "issuewild", "letsencrypt.org"
    0x00, 0x09, 0x69, 0x73, 0x73, 0x75, 0x65, 0x77, 0x69, 0x6c, 0x64, 0x6c, // |..issuewildl| 121
    0x65, 0x74, 0x73, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70, 0x74, 0x2e, 0x6f, // |etsencrypt.o| 133
    0x72, 0x67,                                                             // |rg|           145
];

// ; <<>> SPF query for example.com. and mail.example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SPF
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SPF    "v=spf1 -all"
// mail.example.com.       300    IN     SPF    "v=spf1 ip4:192.0.2.0/24 " "include:_spf.example.com -all"
#[rustfmt::skip]
const M4: [u8; 125] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SPF IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x63, 0x00, 0x01,                                           // |..c..|        24
    // Answer 1 header: ptr->12, type=99, class=1, ttl=300, rdlen=12
    0xc0, 0x0c, 0x00, 0x63, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0c, // |...c.....,..| 29
    // Answer 1 RDATA: "v=spf1 -all"
    0x0b, 0x76, 0x3d, 0x73, 0x70, 0x66, 0x31, 0x20, 0x2d, 0x61, 0x6c, 0x6c, // |.v=spf1 -all| 41
    // Answer 2 header: mail + ptr->12, type=99, class=1, ttl=300, rdlen=55
    0x04, 0x6d, 0x61, 0x69, 0x6c, 0xc0, 0x0c, 0x00, 0x63, 0x00, 0x01, 0x00, // |.mail...c...| 53
    0x00, 0x01, 0x2c, 0x00, 0x37,                                           // |..,.7|        65
    // Answer 2 RDATA: "v=spf1 ip4:192.0.2.0/24 " "include:_spf.example.com -all"
    0x18, 0x76, 0x3d, 0x73, 0x70, 0x66, 0x31, 0x20, 0x69, 0x70, 0x34, 0x3a, // |.v=spf1 ip4:| 70
    0x31, 0x39, 0x32, 0x2e, 0x30, 0x2e, 0x32, 0x2e, 0x30, 0x2f, 0x32, 0x34, // |192.0.2.0/24| 82
    0x20, 0x1d, 0x69, 0x6e, 0x63, 0x6c, 0x75, 0x64, 0x65, 0x3a, 0x5f, 0x73, // | .include:_s| 94
    0x70, 0x66, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, // |pf.example.c| 106
    0x6f, 0x6d, 0x20, 0x2d, 0x61, 0x6c, 0x6c,                               // |om -all|      118
];

// ; <<>> PTR query for 192.0.2.5, delegated as in RFC 2317
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;5.2.0.192.in-addr.arpa.       IN     PTR
//
// ;; ANSWER SECTION:
// 5.2.0.192.in-addr.arpa.        300    IN     CNAME  5.0/26.2.0.192.in-addr.arpa.
// 5.0/26.2.0.192.in-addr.arpa.   300    IN     PTR    host.example.com.
#[rustfmt::skip]
const M5: [u8; 91] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: 5.2.0.192.in-addr.arpa. PTR IN
    0x01, 0x35, 0x01, 0x32, 0x01, 0x30, 0x03, 0x31, 0x39, 0x32, 0x07, 0x69, // |.5.2.0.192.i| 12
    0x6e, 0x2d, 0x61, 0x64, 0x64, 0x72, 0x04, 0x61, 0x72, 0x70, 0x61, 0x00, // |n-addr.arpa.| 24
    0x00, 0x0c, 0x00, 0x01,                                                 // |....|         36
    // Answer 1 header: ptr->12, type=5, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |.........,..| 40
    // Answer 1 RDATA: 5.0/26 + ptr->14 (2.0.192.in-addr.arpa.)
    0x01, 0x35, 0x04, 0x30, 0x2f, 0x32, 0x36, 0xc0, 0x0e,                   // |.5.0/26..|    52
    // Answer 2 header: ptr->52, type=12, class=1, ttl=300, rdlen=18
    0xc0, 0x34, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x12, // |.4.......,..| 61
    // Answer 2 RDATA: host.example.com.
    0x04, 0x68, 0x6f, 0x73, 0x74, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, // |.host.exampl| 73
    0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,                                     // |e.com.|       85
];

// ; <<>> DS query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DS
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DS     2371 13 2 9EB96D8BA9C723A2105CF49128E48E8760E7B7CAF28D0153F6468836 32E8B4E1
// example.com.            300    IN     DS     2371 13 1 351B06C79EC28A35419E4C54B8B7F4DBADB3C7BE
#[rustfmt::skip]
const M6: [u8; 113] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DS IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2b, 0x00, 0x01,                                           // |..+..|        24
    // Answer 1 header: ptr->12, type=43, class=1, ttl=300, rdlen=36
    0xc0, 0x0c, 0x00, 0x2b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x24, // |...+.....,.$| 29
    // Answer 1 RDATA: key_tag=2371, algorithm=13, digest_type=2, SHA-256 digest
    0x09, 0x43, 0x0d, 0x02, 0x9e, 0xb9, 0x6d, 0x8b, 0xa9, 0xc7, 0x23, 0xa2, // |.C....m...#.| 41
    0x10, 0x5c, 0xf4, 0x91, 0x28, 0xe4, 0x8e, 0x87, 0x60, 0xe7, 0xb7, 0xca, // |.\..(...`...| 53
    0xf2, 0x8d, 0x01, 0x53, 0xf6, 0x46, 0x88, 0x36, 0x32, 0xe8, 0xb4, 0xe1, // |...S.F.62...| 65
    // Answer 2 header: ptr->12, type=43, class=1, ttl=300, rdlen=24
    0xc0, 0x0c, 0x00, 0x2b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x18, // |...+.....,..| 77
    // Answer 2 RDATA: key_tag=2371, algorithm=13, digest_type=1, SHA-1 digest
    0x09, 0x43, 0x0d, 0x01, 0x35, 0x1b, 0x06, 0xc7, 0x9e, 0xc2, 0x8a, 0x35, // |.C..5......5| 89
    0x41, 0x9e, 0x4c, 0x54, 0xb8, 0xb7, 0xf4, 0xdb, 0xad, 0xb3, 0xc7, 0xbe, // |A.LT........| 101
];

// ; <<>> SSHFP query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SSHFP
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SSHFP  4 2 FC3B91454CBBD5A3BBA2FFF228064AD63EA25AA90A73CF34BA99C9E9 E6A2CEF7
// example.com.            300    IN     SSHFP  1 1 774AFB0019D7697E06B6F4361BECC908786D8033
#[rustfmt::skip]
const M7: [u8; 109] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SSHFP IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2c, 0x00, 0x01,                                           // |..,..|        24
    // Answer 1 header: ptr->12, type=44, class=1, ttl=300, rdlen=34
    0xc0, 0x0c, 0x00, 0x2c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x22, // |...,.....,."| 29
    // Answer 1 RDATA: algorithm=4, fingerprint_type=2, SHA-256 fingerprint
    0x04, 0x02, 0xfc, 0x3b, 0x91, 0x45, 0x4c, 0xbb, 0xd5, 0xa3, 0xbb, 0xa2, // |...;.EL.....| 41
    0xff, 0xf2, 0x28, 0x06, 0x4a, 0xd6, 0x3e, 0xa2, 0x5a, 0xa9, 0x0a, 0x73, // |..(.J.>.Z..s| 53
    0xcf, 0x34, 0xba, 0x99, 0xc9, 0xe9, 0xe6, 0xa2, 0xce, 0xf7,             // |.4........|   65
    // Answer 2 header: ptr->12, type=44, class=1, ttl=300, rdlen=22
    0xc0, 0x0c, 0x00, 0x2c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x16, // |...,.....,..| 75
    // Answer 2 RDATA: algorithm=1, fingerprint_type=1, SHA-1 fingerprint
    0x01, 0x01, 0x77, 0x4a, 0xfb, 0x00, 0x19, 0xd7, 0x69, 0x7e, 0x06, 0xb6, // |..wJ....i~..| 87
    0xf4, 0x36, 0x1b, 0xec, 0xc9, 0x08, 0x78, 0x6d, 0x80, 0x33,             // |.6....xm.3|   99
];

// ; <<>> TLSA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     TLSA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     TLSA   3 1 1 5759305DD011072D9454B16312EC7E3444B52708E599D546C509C9C4 1A168BF2
// example.com.            300    IN     TLSA   2 0 2 57738CAF6F89F0879B45EC9E63E9B21BFD11FCE934F55AF74C0C95E1 4FB87C31179B9BEDAEBADCF1BCA55F630C77EA108B275DC15D7F04E0 A9572EEE7EEF8B64
#[rustfmt::skip]
const M8: [u8; 155] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. TLSA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x34, 0x00, 0x01,                                           // |..4..|        24
    // Answer 1 header: ptr->12, type=52, class=1, ttl=300, rdlen=35
    0xc0, 0x0c, 0x00, 0x34, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x23, // |...4.....,.#| 29
    // Answer 1 RDATA: usage=3, selector=1, matching_type=1, SHA-256 of the public key
    0x03, 0x01, 0x01, 0x57, 0x59, 0x30, 0x5d, 0xd0, 0x11, 0x07, 0x2d, 0x94, // |...WY0]...-.| 41
    0x54, 0xb1, 0x63, 0x12, 0xec, 0x7e, 0x34, 0x44, 0xb5, 0x27, 0x08, 0xe5, // |T.c..~4D.'..| 53
    0x99, 0xd5, 0x46, 0xc5, 0x09, 0xc9, 0xc4, 0x1a, 0x16, 0x8b, 0xf2,       // |..F........|  65
    // Answer 2 header: ptr->12, type=52, class=1, ttl=300, rdlen=67
    0xc0, 0x0c, 0x00, 0x34, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x43, // |...4.....,.C| 76
    // Answer 2 RDATA: usage=2, selector=0, matching_type=2, SHA-512 of the certificate
    0x02, 0x00, 0x02, 0x57, 0x73, 0x8c, 0xaf, 0x6f, 0x89, 0xf0, 0x87, 0x9b, // |...Ws..o....| 88
    0x45, 0xec, 0x9e, 0x63, 0xe9, 0xb2, 0x1b, 0xfd, 0x11, 0xfc, 0xe9, 0x34, // |E..c.......4| 100
    0xf5, 0x5a, 0xf7, 0x4c, 0x0c, 0x95, 0xe1, 0x4f, 0xb8, 0x7c, 0x31, 0x17, // |.Z.L...O.|1.| 112
    0x9b, 0x9b, 0xed, 0xae, 0xba, 0xdc, 0xf1, 0xbc, 0xa5, 0x5f, 0x63, 0x0c, // |........._c.| 124
    0x77, 0xea, 0x10, 0x8b, 0x27, 0x5d, 0xc1, 0x5d, 0x7f, 0x04, 0xe0, 0xa9, // |w...'].]....| 136
    0x57, 0x2e, 0xee, 0x7e, 0xef, 0x8b, 0x64,                               // |W..~..d|      148
];

// ; <<>> NAPTR query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NAPTR
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NAPTR  100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .
// example.com.            300    IN     NAPTR  100 20 "s" "SIP+D2U" "" _sip._udp.example.com.
#[rustfmt::skip]
const M9: [u8; 134] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NAPTR IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x23, 0x00, 0x01,                                           // |..#..|        24
    // Answer 1 header: ptr->12, type=35, class=1, ttl=300, rdlen=43
    0xc0, 0x0c, 0x00, 0x23, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x2b, // |...#.....,.+| 29
    // Answer 1 RDATA: order=100, preference=10, flags, services, regexp, replacement=.
    0x00, 0x64, 0x00, 0x0a, 0x01, 0x75, 0x07, 0x45, 0x32, 0x55, 0x2b, 0x73, // |.d...u.E2U+s| 41
    0x69, 0x70, 0x1b, 0x21, 0x5e, 0x2e, 0x2a, 0x24, 0x21, 0x73, 0x69, 0x70, // |ip.!^.*$!sip| 53
    0x3a, 0x69, 0x6e, 0x66, 0x6f, 0x40, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, // |:info@exampl| 65
    0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x21, 0x00,                               // |e.com!.|      77
    // Answer 2 header: ptr->12, type=35, class=1, ttl=300, rdlen=38
    0xc0, 0x0c, 0x00, 0x23, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x26, // |...#.....,.&| 84
    // Answer 2 RDATA: order=100, preference=20, flags, services, empty regexp, replacement (uncompressed)
    0x00, 0x64, 0x00, 0x14, 0x01, 0x73, 0x07, 0x53, 0x49, 0x50, 0x2b, 0x44, // |.d...s.SIP+D| 96
    0x32, 0x55, 0x00, 0x04, 0x5f, 0x73, 0x69, 0x70, 0x04, 0x5f, 0x75, 0x64, // |2U.._sip._ud| 108
    0x70, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, // |p.example.co| 120
    0x6d, 0x00,                                                             // |m.|           132
];

// ; <<>> SVCB query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SVCB
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SVCB   1 svc.example.com. alpn="h2,h3" port=8443 ipv4hint=192.0.2.1
// example.com.            300    IN     SVCB   2 . alpn="h2" ipv6hint=2001:db8::1
#[rustfmt::skip]
const M10: [u8; 126] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SVCB IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x40, 0x00, 0x01,                                           // |..@..|        24
    // Answer 1 header: ptr->12, type=64, class=1, ttl=300, rdlen=43
    0xc0, 0x0c, 0x00, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x2b, // |...@.....,.+| 29
    // Answer 1 RDATA: priority=1, target=svc.example.com., alpn, port, ipv4hint
    0x00, 0x01, 0x03, 0x73, 0x76, 0x63, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |...svc.examp| 41
    0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x06, 0x02, // |le.com......| 53
    0x68, 0x32, 0x02, 0x68, 0x33, 0x00, 0x03, 0x00, 0x02, 0x20, 0xfb, 0x00, // |h2.h3.... ..| 65
    0x04, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x01,                               // |.......|      77
    // Answer 2 header: ptr->12, type=64, class=1, ttl=300, rdlen=30
    0xc0, 0x0c, 0x00, 0x40, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1e, // |...@.....,..| 84
    // Answer 2 RDATA: priority=2, target=., alpn, ipv6hint
    0x00, 0x02, 0x00, 0x00, 0x01, 0x00, 0x03, 0x02, 0x68, 0x32, 0x00, 0x06, // |........h2..| 96
    0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |.. .........| 108
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01,                                     // |......|       120
];

// ; <<>> HTTPS query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     HTTPS
//
// ;; ANSWER SECTION:
// example.com.            300    IN     HTTPS  1 . alpn="h3,h2" ipv4hint=192.0.2.1
// example.com.            300    IN     HTTPS  2 svc.example.com. alpn="h2" no-default-alpn port=8443
#[rustfmt::skip]
const M11: [u8; 110] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. HTTPS IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x41, 0x00, 0x01,                                           // |..A..|        24
    // Answer 1 header: ptr->12, type=65, class=1, ttl=300, rdlen=21
    0xc0, 0x0c, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x15, // |...A.....,..| 29
    // Answer 1 RDATA: priority=1, target=., alpn, ipv4hint
    0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x06, 0x02, 0x68, 0x33, 0x02, 0x68, // |........h3.h| 41
    0x32, 0x00, 0x04, 0x00, 0x04, 0xc0, 0x00, 0x02, 0x01,                   // |2........|    53
    // Answer 2 header: ptr->12, type=65, class=1, ttl=300, rdlen=36
    0xc0, 0x0c, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x24, // |...A.....,.$| 62
    // Answer 2 RDATA: priority=2, target=svc.example.com., alpn, no-default-alpn, port
    0x00, 0x02, 0x03, 0x73, 0x76, 0x63, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |...svc.examp| 74
    0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x03, 0x02, // |le.com......| 86
    0x68, 0x32, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x20, 0xfb, // |h2........ .| 98
];

// ; <<>> DNSKEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DNSKEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DNSKEY 257 3 15 6oCGUjK1A1tgowGT0ngv8hCsABk+f2AnGrynR9shw+8=
// example.com.            300    IN     DNSKEY 256 3 13 6hivEe+26rnfRgGJSoNxuhasqD9kewK10d6SqSWdSjv3e+BXlQmxVs1Y IMatfGNrNEXD/sm1yRhGdO4uiQOO6g==
#[rustfmt::skip]
const M12: [u8; 157] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DNSKEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x30, 0x00, 0x01,                                           // |..0..|        24
    // Answer 1 header: ptr->12, type=48, class=1, ttl=300, rdlen=36
    0xc0, 0x0c, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x24, // |...0.....,.$| 29
    // Answer 1 RDATA: flags=257, protocol=3, algorithm=15, Ed25519 public key
    0x01, 0x01, 0x03, 0x0f, 0xea, 0x80, 0x86, 0x52, 0x32, 0xb5, 0x03, 0x5b, // |.......R2..[| 41
    0x60, 0xa3, 0x01, 0x93, 0xd2, 0x78, 0x2f, 0xf2, 0x10, 0xac, 0x00, 0x19, // |`....x/.....| 53
    0x3e, 0x7f, 0x60, 0x27, 0x1a, 0xbc, 0xa7, 0x47, 0xdb, 0x21, 0xc3, 0xef, // |>.`'...G.!..| 65
    // Answer 2 header: ptr->12, type=48, class=1, ttl=300, rdlen=68
    0xc0, 0x0c, 0x00, 0x30, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x44, // |...0.....,.D| 77
    // Answer 2 RDATA: flags=256, protocol=3, algorithm=13, P-256 public key
    0x01, 0x00, 0x03, 0x0d, 0xea, 0x18, 0xaf, 0x11, 0xef, 0xb6, 0xea, 0xb9, // |............| 89
    0xdf, 0x46, 0x01, 0x89, 0x4a, 0x83, 0x71, 0xba, 0x16, 0xac, 0xa8, 0x3f, // |.F..J.q....?| 101
    0x64, 0x7b, 0x02, 0xb5, 0xd1, 0xde, 0x92, 0xa9, 0x25, 0x9d, 0x4a, 0x3b, // |d{......%.J;| 113
    0xf7, 0x7b, 0xe0, 0x57, 0x95, 0x09, 0xb1, 0x56, 0xcd, 0x58, 0x20, 0xc6, // |.{.W...V.X .| 125
    0xad, 0x7c, 0x63, 0x6b, 0x34, 0x45, 0xc3, 0xfe, 0xc9, 0xb5, 0xc9, 0x18, // |.|ck4E......| 137
    0x46, 0x74, 0xee, 0x2e, 0x89, 0x03, 0x8e, 0xea,                         // |Ft......|     149
];

// ; <<>> RRSIG query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     RRSIG
//
// ;; ANSWER SECTION:
// example.com.            300    IN     RRSIG  A 13 2 300 20270126000000 20261227000000 2371 example.com. QZLQ2SkPYCaYAzm38XR48o4wnU982BX2x4flODljqDVfg6xXeV3R932e fSYFL4n/Bca8VwTRkO+q8MD3sy6i+g==
// example.com.            300    IN     RRSIG  DNSKEY 13 2 3600 20270126000000 20261227000000 2371 example.com. mZfjFb8PwKWitiX64g29SF/OPobvNley7CVtrdP7VDpt8atsNhqbaS7P 6CWa9We9LU16H3i5pqCvvnwyCIoR/A==
#[rustfmt::skip]
const M13: [u8; 243] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. RRSIG IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2e, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=46, class=1, ttl=300, rdlen=95
    0xc0, 0x0c, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x5f, // |.........,._| 29
    // Answer 1 RDATA: covers A, alg=13, labels=2, TTL=300, times, key tag, signer, signature
    0x00, 0x01, 0x0d, 0x02, 0x00, 0x00, 0x01, 0x2c, 0x6b, 0x57, 0xe2, 0x00, // |.......,kW..| 41
    0x6b, 0x30, 0x55, 0x00, 0x09, 0x43, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |k0U..C.examp| 53
    0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x41, 0x92, 0xd0, 0xd9, 0x29, // |le.com.A...)| 65
    0x0f, 0x60, 0x26, 0x98, 0x03, 0x39, 0xb7, 0xf1, 0x74, 0x78, 0xf2, 0x8e, // |.`&..9..tx..| 77
    0x30, 0x9d, 0x4f, 0x7c, 0xd8, 0x15, 0xf6, 0xc7, 0x87, 0xe5, 0x38, 0x39, // |0.O|......89| 89
    0x63, 0xa8, 0x35, 0x5f, 0x83, 0xac, 0x57, 0x79, 0x5d, 0xd1, 0xf7, 0x7d, // |c.5_..Wy]..}| 101
    0x9e, 0x7d, 0x26, 0x05, 0x2f, 0x89, 0xff, 0x05, 0xc6, 0xbc, 0x57, 0x04, // |.}&./.....W.| 113
    0xd1, 0x90, 0xef, 0xaa, 0xf0, 0xc0, 0xf7, 0xb3, 0x2e, 0xa2, 0xfa,       // |...........|  125
    // Answer 2 header: ptr->12, type=46, class=1, ttl=300, rdlen=95
    0xc0, 0x0c, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x5f, // |.........,._| 136
    // Answer 2 RDATA: covers DNSKEY, alg=13, labels=2, TTL=3600, times, key tag, signer, signature
    0x00, 0x30, 0x0d, 0x02, 0x00, 0x00, 0x0e, 0x10, 0x6b, 0x57, 0xe2, 0x00, // |.0......kW..| 148
    0x6b, 0x30, 0x55, 0x00, 0x09, 0x43, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |k0U..C.examp| 160
    0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x99, 0x97, 0xe3, 0x15, 0xbf, // |le.com......| 172
    0x0f, 0xc0, 0xa5, 0xa2, 0xb6, 0x25, 0xfa, 0xe2, 0x0d, 0xbd, 0x48, 0x5f, // |.....%....H_| 184
    0xce, 0x3e, 0x86, 0xef, 0x36, 0x57, 0xb2, 0xec, 0x25, 0x6d, 0xad, 0xd3, // |.>..6W..%m..| 196
    0xfb, 0x54, 0x3a, 0x6d, 0xf1, 0xab, 0x6c, 0x36, 0x1a, 0x9b, 0x69, 0x2e, // |.T:m..l6..i.| 208
    0xcf, 0xe8, 0x25, 0x9a, 0xf5, 0x67, 0xbd, 0x2d, 0x4d, 0x7a, 0x1f, 0x78, // |..%..g.-Mz.x| 220
    0xb9, 0xa6, 0xa0, 0xaf, 0xbe, 0x7c, 0x32, 0x08, 0x8a, 0x11, 0xfc,       // |.....|2....|  232
];

// ; <<>> NSEC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NSEC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NSEC   www.example.com. A NS SOA MX TXT AAAA RRSIG NSEC DNSKEY CAA
// example.com.            300    IN     NSEC   \000.example.com. RRSIG NSEC TYPE128
#[rustfmt::skip]
const M14: [u8; 116] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NSEC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2f, 0x00, 0x01,                                           // |../..|        24
    // Answer 1 header: ptr->12, type=47, class=1, ttl=300, rdlen=29
    0xc0, 0x0c, 0x00, 0x2f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1d, // |.../.....,..| 29
    // Answer 1 RDATA: next=www.example.com., bitmaps of windows 0 and 1
    0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // |.www.example| 41
    0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x07, 0x62, 0x01, 0x80, 0x08, 0x00, // |.com...b....| 53
    0x03, 0x80, 0x01, 0x01, 0x40,                                           // |....@|        65
    // Answer 2 header: ptr->12, type=47, class=1, ttl=300, rdlen=34
    0xc0, 0x0c, 0x00, 0x2f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x22, // |.../.....,."| 70
    // Answer 2 RDATA: next=\000.example.com., bitmap of window 0
    0x01, 0x00, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, // |...example.c| 82
    0x6f, 0x6d, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, // |om..........| 94
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,             // |..........|   106
];

// ; <<>> NSEC3 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NSEC3
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NSEC3  1 1 0 - CLNG91VHENR5P2TQ4GA39O4B5U20C8OD A NS SOA MX RRSIG DNSKEY
// example.com.            300    IN     NSEC3  1 0 10 AABBCCDD S9AQDRRIS4KEPRS7LHCQOC2BSD4ES3SM
#[rustfmt::skip]
const M15: [u8; 118] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NSEC3 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x32, 0x00, 0x01,                                           // |..2..|        24
    // Answer 1 header: ptr->12, type=50, class=1, ttl=300, rdlen=35
    0xc0, 0x0c, 0x00, 0x32, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x23, // |...2.....,.#| 29
    // Answer 1 RDATA: algorithm=1, opt-out, iterations=0, no salt, hash, bitmap
    0x01, 0x01, 0x00, 0x00, 0x00, 0x14, 0x65, 0x6f, 0x04, 0x87, 0xf1, 0x75, // |......eo...u| 41
    0xf6, 0x5c, 0x8b, 0xba, 0x24, 0x14, 0x34, 0xe0, 0x8b, 0x2f, 0x84, 0x06, // |.\..$.4../..| 53
    0x23, 0x0d, 0x00, 0x07, 0x62, 0x01, 0x00, 0x00, 0x00, 0x02, 0x80,       // |#...b......|  65
    // Answer 2 header: ptr->12, type=50, class=1, ttl=300, rdlen=30
    0xc0, 0x0c, 0x00, 0x32, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1e, // |...2.....,..| 76
    // Answer 2 RDATA: algorithm=1, flags=0, iterations=10, salt, hash, no bitmap
    0x01, 0x00, 0x00, 0x0a, 0x04, 0xaa, 0xbb, 0xcc, 0xdd, 0x14, 0xe2, 0x55, // |...........U| 88
    0xa6, 0xef, 0x72, 0xe1, 0x28, 0xec, 0xef, 0x87, 0xac, 0x59, 0xac, 0x30, // |..r.(....Y.0| 100
    0x4b, 0xe3, 0x48, 0xee, 0x0f, 0x96,                                     // |K.H...|       112
];

// ; <<>> NSEC3PARAM query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NSEC3PARAM
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NSEC3PARAM 1 0 0 -
// example.com.            300    IN     NSEC3PARAM 1 0 10 AABBCCDD
#[rustfmt::skip]
const M16: [u8; 67] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NSEC3PARAM IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x33, 0x00, 0x01,                                           // |..3..|        24
    // Answer 1 header: ptr->12, type=51, class=1, ttl=300, rdlen=5
    0xc0, 0x0c, 0x00, 0x33, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x05, // |...3.....,..| 29
    // Answer 1 RDATA: algorithm=1, flags=0, iterations=0, no salt
    0x01, 0x00, 0x00, 0x00, 0x00,                                           // |.....|        41
    // Answer 2 header: ptr->12, type=51, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x33, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |...3.....,..| 46
    // Answer 2 RDATA: algorithm=1, flags=0, iterations=10, salt
    0x01, 0x00, 0x00, 0x0a, 0x04, 0xaa, 0xbb, 0xcc, 0xdd,                   // |.........|    58
];

// ; <<>> CDS query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     CDS
//
// ;; ANSWER SECTION:
// example.com.            300    IN     CDS    2371 13 2 5CE294791C870AA389A047FEFA161BFFABA4AF0818E67264E9313F70 9B4D388D
// example.com.            300    IN     CDS    0 0 0 00
#[rustfmt::skip]
const M17: [u8; 94] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. CDS IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3b, 0x00, 0x01,                                           // |..;..|        24
    // Answer 1 header: ptr->12, type=59, class=1, ttl=300, rdlen=36
    0xc0, 0x0c, 0x00, 0x3b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x24, // |...;.....,.$| 29
    // Answer 1 RDATA: key_tag=2371, algorithm=13, digest_type=2, SHA-256 digest
    0x09, 0x43, 0x0d, 0x02, 0x5c, 0xe2, 0x94, 0x79, 0x1c, 0x87, 0x0a, 0xa3, // |.C..\..y....| 41
    0x89, 0xa0, 0x47, 0xfe, 0xfa, 0x16, 0x1b, 0xff, 0xab, 0xa4, 0xaf, 0x08, // |..G.........| 53
    0x18, 0xe6, 0x72, 0x64, 0xe9, 0x31, 0x3f, 0x70, 0x9b, 0x4d, 0x38, 0x8d, // |..rd.1?p.M8.| 65
    // Answer 2 header: ptr->12, type=59, class=1, ttl=300, rdlen=5
    0xc0, 0x0c, 0x00, 0x3b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x05, // |...;.....,..| 77
    // Answer 2 RDATA: key_tag=0, algorithm=0, digest_type=0, the delete form of RFC 8078
    0x00, 0x00, 0x00, 0x00, 0x00,                                           // |.....|        89
];

// ; <<>> CDNSKEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     CDNSKEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     CDNSKEY 257 3 13 K8N22dCdeNuTh6Rl6zTKa4Db5Bh96CjBNweZxVJvjFRZNKjtFO+9CYEp Pw1767GYlySEoqlYWL41SINu26ISYw==
// example.com.            300    IN     CDNSKEY 0 3 0 AA==
#[rustfmt::skip]
const M18: [u8; 126] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. CDNSKEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3c, 0x00, 0x01,                                           // |..<..|        24
    // Answer 1 header: ptr->12, type=60, class=1, ttl=300, rdlen=68
    0xc0, 0x0c, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x44, // |...<.....,.D| 29
    // Answer 1 RDATA: flags=257, protocol=3, algorithm=13, P-256 public key
    0x01, 0x01, 0x03, 0x0d, 0x2b, 0xc3, 0x76, 0xd9, 0xd0, 0x9d, 0x78, 0xdb, // |....+.v...x.| 41
    0x93, 0x87, 0xa4, 0x65, 0xeb, 0x34, 0xca, 0x6b, 0x80, 0xdb, 0xe4, 0x18, // |...e.4.k....| 53
    0x7d, 0xe8, 0x28, 0xc1, 0x37, 0x07, 0x99, 0xc5, 0x52, 0x6f, 0x8c, 0x54, // |}.(.7...Ro.T| 65
    0x59, 0x34, 0xa8, 0xed, 0x14, 0xef, 0xbd, 0x09, 0x81, 0x29, 0x3f, 0x0d, // |Y4.......)?.| 77
    0x7b, 0xeb, 0xb1, 0x98, 0x97, 0x24, 0x84, 0xa2, 0xa9, 0x58, 0x58, 0xbe, // |{....$...XX.| 89
    0x35, 0x48, 0x83, 0x6e, 0xdb, 0xa2, 0x12, 0x63,                         // |5H.n...c|     101
    // Answer 2 header: ptr->12, type=60, class=1, ttl=300, rdlen=5
    0xc0, 0x0c, 0x00, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x05, // |...<.....,..| 109
    // Answer 2 RDATA: flags=0, protocol=3, algorithm=0, the delete form of RFC 8078
    0x00, 0x00, 0x03, 0x00, 0x00,                                           // |.....|        121
];

// ; <<>> RP query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     RP
//
// ;; ANSWER SECTION:
// example.com.            300    IN     RP     hostmaster.example.com. info.example.com.
// example.com.            300    IN     RP     . .
#[rustfmt::skip]
const M19: [u8; 75] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. RP IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x11, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=17, class=1, ttl=300, rdlen=20
    0xc0, 0x0c, 0x00, 0x11, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x14, // |.........,..| 29
    // Answer 1 RDATA: hostmaster.example.com. and info.example.com., each compressed to a label and ptr->12
    0x0a, 0x68, 0x6f, 0x73, 0x74, 0x6d, 0x61, 0x73, 0x74, 0x65, 0x72, 0xc0, // |.hostmaster.| 41
    0x0c, 0x04, 0x69, 0x6e, 0x66, 0x6f, 0xc0, 0x0c,                         // |..info..|     53
    // Answer 2 header: ptr->12, type=17, class=1, ttl=300, rdlen=2
    0xc0, 0x0c, 0x00, 0x11, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x02, // |.........,..| 61
    // Answer 2 RDATA: the root name twice, for no mailbox and no TXT name
    0x00, 0x00,                                                             // |..|           73
];

// ; <<>> LOC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     LOC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     LOC    42 21 54.000 N 71 6 18.000 W -24.00m 30m 10000m 10m
// example.com.            300    IN     LOC    90 0 0.000 S 180 0 0.000 W -100000.00m 0.00m 0.00m 0.00m
#[rustfmt::skip]
const M20: [u8; 85] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. LOC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x1d, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=29, class=1, ttl=300, rdlen=16
    0xc0, 0x0c, 0x00, 0x1d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, // |.........,..| 29
    // Answer 1 RDATA: version=0, size=0x33, horiz_pre=0x16, vert_pre=0x13, latitude, longitude, altitude
    0x00, 0x33, 0x16, 0x13, 0x89, 0x17, 0x2d, 0xd0, 0x70, 0xbe, 0x15, 0xf0, // |.3....-.p...| 41
    0x00, 0x98, 0x8d, 0x20,                                                 // |... |         53
    // Answer 2 header: ptr->12, type=29, class=1, ttl=300, rdlen=16
    0xc0, 0x0c, 0x00, 0x1d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, // |.........,..| 57
    // Answer 2 RDATA: version=0, size, horiz_pre and vert_pre 0, the south pole, 180 W, the lowest altitude
    0x00, 0x00, 0x00, 0x00, 0x6c, 0xb0, 0x27, 0x00, 0x59, 0x60, 0x4e, 0x00, // |....l.'.Y`N.| 69
    0x00, 0x00, 0x00, 0x00,                                                 // |....|         81
];

// ; <<>> CERT query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     CERT
//
// ;; ANSWER SECTION:
// example.com.            300    IN     CERT   PGP 0 0 AQIDBAUGBwg=
// example.com.            300    IN     CERT   IPKIX 12345 RSASHA256 aHR0cHM6Ly9leGFtcGxlLmNvbS9jZXJ0
#[rustfmt::skip]
const M21: [u8; 95] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. CERT IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x25, 0x00, 0x01,                                           // |..%..|        24
    // Answer 1 header: ptr->12, type=37, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x00, 0x25, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |...%.....,..| 29
    // Answer 1 RDATA: type=3 (PGP), key_tag=0, algorithm=0, an 8-octet packet
    0x00, 0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // |............| 41
    0x08,                                                                   // |.|            53
    // Answer 2 header: ptr->12, type=37, class=1, ttl=300, rdlen=29
    0xc0, 0x0c, 0x00, 0x25, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1d, // |...%.....,..| 54
    // Answer 2 RDATA: type=4 (IPKIX), key_tag=12345, algorithm=8, a URL
    0x00, 0x04, 0x30, 0x39, 0x08, 0x68, 0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, // |..09.https:/| 66
    0x2f, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, // |/example.com| 78
    0x2f, 0x63, 0x65, 0x72, 0x74,                                           // |/cert|        90
];

// ; <<>> DNAME query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DNAME
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DNAME  example.net.
// example.com.            300    IN     DNAME  sub.example.com.
#[rustfmt::skip]
const M22: [u8; 72] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DNAME IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x27, 0x00, 0x01,                                           // |..'..|        24
    // Answer 1 header: ptr->12, type=39, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |...'.....,..| 29
    // Answer 1 RDATA: example.net.
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x6e, 0x65, 0x74, // |.example.net| 41
    0x00,                                                                   // |.|            53
    // Answer 2 header: ptr->12, type=39, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x27, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...'.....,..| 54
    // Answer 2 RDATA: sub.example.com., compressed to a label and ptr->12
    0x03, 0x73, 0x75, 0x62, 0xc0, 0x0c,                                     // |.sub..|       66
];

// ; <<>> IPSECKEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     IPSECKEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     IPSECKEY 10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==
// example.com.            300    IN     IPSECKEY 10 3 0 mygateway.example.com.
#[rustfmt::skip]
const M23: [u8; 120] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. IPSECKEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2d, 0x00, 0x01,                                           // |..-..|        24
    // Answer 1 header: ptr->12, type=45, class=1, ttl=300, rdlen=41
    0xc0, 0x0c, 0x00, 0x2d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x29, // |...-.....,.)| 29
    // Answer 1 RDATA: precedence=10, gateway_type=1, algorithm=2, 192.0.2.38, an RSA key
    0x0a, 0x01, 0x02, 0xc0, 0x00, 0x02, 0x26, 0x01, 0x03, 0x51, 0x53, 0x79, // |......&..QSy| 41
    0x86, 0xed, 0x35, 0x53, 0x3b, 0x60, 0x64, 0x47, 0x8e, 0xee, 0xb2, 0x7b, // |..5S;`dG...{| 53
    0x5b, 0xd7, 0x4d, 0xae, 0x14, 0x9b, 0x6e, 0x81, 0xba, 0x3a, 0x05, 0x21, // |[.M...n..:.!| 65
    0xaf, 0x82, 0xab, 0x78, 0x01,                                           // |...x.|        77
    // Answer 2 header: ptr->12, type=45, class=1, ttl=300, rdlen=26
    0xc0, 0x0c, 0x00, 0x2d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1a, // |...-.....,..| 82
    // Answer 2 RDATA: precedence=10, gateway_type=3, algorithm=0, mygateway.example.com., no key
    0x0a, 0x03, 0x00, 0x09, 0x6d, 0x79, 0x67, 0x61, 0x74, 0x65, 0x77, 0x61, // |....mygatewa| 94
    0x79, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, // |y.example.co| 106
    0x6d, 0x00,                                                             // |m.|           118
];

// ; <<>> DHCID query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DHCID
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DHCID  AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=
// example.com.            300    IN     DHCID  AAEBOSD+XR3Os/0LozeXVqcNc7FwCfQdWL3b/NaiUDlW2No=
#[rustfmt::skip]
const M24: [u8; 123] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DHCID IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x31, 0x00, 0x01,                                           // |..1..|        24
    // Answer 1 header: ptr->12, type=49, class=1, ttl=300, rdlen=35
    0xc0, 0x0c, 0x00, 0x31, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x23, // |...1.....,.#| 29
    // Answer 1 RDATA: identifier_type=2 (DUID), digest_type=1 (SHA-256), digest
    0x00, 0x02, 0x01, 0x63, 0x6f, 0xc0, 0xb8, 0x27, 0x1c, 0x82, 0x82, 0x5b, // |...co..'...[| 41
    0xb1, 0xac, 0x5c, 0x41, 0xcf, 0x53, 0x51, 0xaa, 0x69, 0xb4, 0xfe, 0xbd, // |..\A.SQ.i...| 53
    0x94, 0xe8, 0xf1, 0x7c, 0xdb, 0x95, 0x00, 0x0d, 0xa4, 0x8c, 0x40,       // |...|......@|  65
    // Answer 2 header: ptr->12, type=49, class=1, ttl=300, rdlen=35
    0xc0, 0x0c, 0x00, 0x31, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x23, // |...1.....,.#| 76
    // Answer 2 RDATA: identifier_type=1 (client identifier), digest_type=1 (SHA-256), digest
    0x00, 0x01, 0x01, 0x39, 0x20, 0xfe, 0x5d, 0x1d, 0xce, 0xb3, 0xfd, 0x0b, // |...9 .].....| 88
    0xa3, 0x37, 0x97, 0x56, 0xa7, 0x0d, 0x73, 0xb1, 0x70, 0x09, 0xf4, 0x1d, // |.7.V..s.p...| 100
    0x58, 0xbd, 0xdb, 0xfc, 0xd6, 0xa2, 0x50, 0x39, 0x56, 0xd8, 0xda,       // |X.....P9V..|  112
];

// ; <<>> SMIMEA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SMIMEA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SMIMEA 3 1 1 D853DE8ABDDBB5EB1FD4BE5A3091D0A4484319B01C7408F54E24C513 3D76A727
// example.com.            300    IN     SMIMEA 3 0 0 3082010A
#[rustfmt::skip]
const M25: [u8; 95] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SMIMEA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x35, 0x00, 0x01,                                           // |..5..|        24
    // Answer 1 header: ptr->12, type=53, class=1, ttl=300, rdlen=35
    0xc0, 0x0c, 0x00, 0x35, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x23, // |...5.....,.#| 29
    // Answer 1 RDATA: certificate_usage=3, selector=1, matching_type=1, SHA-256 digest
    0x03, 0x01, 0x01, 0xd8, 0x53, 0xde, 0x8a, 0xbd, 0xdb, 0xb5, 0xeb, 0x1f, // |....S.......| 41
    0xd4, 0xbe, 0x5a, 0x30, 0x91, 0xd0, 0xa4, 0x48, 0x43, 0x19, 0xb0, 0x1c, // |..Z0...HC...| 53
    0x74, 0x08, 0xf5, 0x4e, 0x24, 0xc5, 0x13, 0x3d, 0x76, 0xa7, 0x27,       // |t..N$..=v.'|  65
    // Answer 2 header: ptr->12, type=53, class=1, ttl=300, rdlen=7
    0xc0, 0x0c, 0x00, 0x35, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x07, // |...5.....,..| 76
    // Answer 2 RDATA: certificate_usage=3, selector=0, matching_type=0, the start of a certificate
    0x03, 0x00, 0x00, 0x30, 0x82, 0x01, 0x0a,                               // |...0...|      88
];

// ; <<>> OPENPGPKEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     OPENPGPKEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     OPENPGPKEY mDMEYbG16RYJKwYBBAHaRw8BAQdASA==
// example.com.            300    IN     OPENPGPKEY AA==
#[rustfmt::skip]
const M26: [u8; 76] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. OPENPGPKEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3d, 0x00, 0x01,                                           // |..=..|        24
    // Answer 1 header: ptr->12, type=61, class=1, ttl=300, rdlen=22
    0xc0, 0x0c, 0x00, 0x3d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x16, // |...=.....,..| 29
    // Answer 1 RDATA: the start of an OpenPGP public key packet
    0x98, 0x33, 0x04, 0x61, 0xb1, 0xb5, 0xe9, 0x16, 0x09, 0x2b, 0x06, 0x01, // |.3.a.....+..| 41
    0x04, 0x01, 0xda, 0x47, 0x0f, 0x01, 0x01, 0x07, 0x40, 0x48,             // |...G....@H|   53
    // Answer 2 header: ptr->12, type=61, class=1, ttl=300, rdlen=1
    0xc0, 0x0c, 0x00, 0x3d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x01, // |...=.....,..| 63
    // Answer 2 RDATA: a single octet, the shortest key
    0x00,                                                                   // |.|            75
];

// ; <<>> URI query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     URI
//
// ;; ANSWER SECTION:
// example.com.            300    IN     URI    10 1 "ftp://ftp1.example.com/public"
// example.com.            300    IN     URI    20 0 "http://www.example.com/path"
#[rustfmt::skip]
const M27: [u8; 117] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. URI IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x00, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=256, class=1, ttl=300, rdlen=33
    0xc0, 0x0c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x21, // |.........,.!| 29
    // Answer 1 RDATA: priority=10, weight=1, target
    0x00, 0x0a, 0x00, 0x01, 0x66, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x66, 0x74, // |....ftp://ft| 41
    0x70, 0x31, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, // |p1.example.c| 53
    0x6f, 0x6d, 0x2f, 0x70, 0x75, 0x62, 0x6c, 0x69, 0x63,                   // |om/public|    65
    // Answer 2 header: ptr->12, type=256, class=1, ttl=300, rdlen=31
    0xc0, 0x0c, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1f, // |.........,..| 74
    // Answer 2 RDATA: priority=20, weight=0, target
    0x00, 0x14, 0x00, 0x00, 0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x77, // |....http://w| 86
    0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, // |ww.example.c| 98
    0x6f, 0x6d, 0x2f, 0x70, 0x61, 0x74, 0x68,                               // |om/path|      110
];

// ; <<>> AFSDB query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     AFSDB
//
// ;; ANSWER SECTION:
// example.com.            300    IN     AFSDB  1 afs1.example.com.
// example.com.            300    IN     AFSDB  2 dce.example.net.
#[rustfmt::skip]
const M28: [u8; 81] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. AFSDB IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x12, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=18, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x12, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |.........,..| 29
    // Answer 1 RDATA: subtype=1, afs1.example.com., compressed to a label and ptr->12
    0x00, 0x01, 0x04, 0x61, 0x66, 0x73, 0x31, 0xc0, 0x0c,                   // |...afs1..|    41
    // Answer 2 header: ptr->12, type=18, class=1, ttl=300, rdlen=19
    0xc0, 0x0c, 0x00, 0x12, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x13, // |.........,..| 50
    // Answer 2 RDATA: subtype=2, dce.example.net.
    0x00, 0x02, 0x03, 0x64, 0x63, 0x65, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |...dce.examp| 62
    0x6c, 0x65, 0x03, 0x6e, 0x65, 0x74, 0x00,                               // |le.net.|      74
];

// ; <<>> NSAP query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NSAP
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NSAP   0x47000580005a0000000001e133ffffff00016100
// example.com.            300    IN     NSAP   0x47000580005a0000000001e133ffffff00016200
#[rustfmt::skip]
const M29: [u8; 93] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NSAP IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x16, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=22, class=1, ttl=300, rdlen=20
    0xc0, 0x0c, 0x00, 0x16, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x14, // |.........,..| 29
    // Answer 1 RDATA: the NSAP of bsdi1.nsap.nist.gov. of RFC 1706 section 7
    0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe1, // |G....Z......| 41
    0x33, 0xff, 0xff, 0xff, 0x00, 0x01, 0x61, 0x00,                         // |3.....a.|     53
    // Answer 2 header: ptr->12, type=22, class=1, ttl=300, rdlen=20
    0xc0, 0x0c, 0x00, 0x16, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x14, // |.........,..| 61
    // Answer 2 RDATA: the NSAP of bsdi2.nsap.nist.gov. of RFC 1706 section 7
    0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe1, // |G....Z......| 73
    0x33, 0xff, 0xff, 0xff, 0x00, 0x01, 0x62, 0x00,                         // |3.....b.|     85
];

// ; <<>> KEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     KEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     KEY    512 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=
// example.com.            300    IN     KEY    49664 3 15
#[rustfmt::skip]
const M30: [u8; 93] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. KEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x19, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=25, class=1, ttl=300, rdlen=36
    0xc0, 0x0c, 0x00, 0x19, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x24, // |.........,.$| 29
    // Answer 1 RDATA: flags=512, protocol=3, algorithm=15, the ED25519 key of RFC 8080 section 6.1
    0x02, 0x00, 0x03, 0x0f, 0x97, 0x4d, 0x96, 0xa2, 0x2d, 0x22, 0x4b, 0xc0, // |.....M..-"K.| 41
    0x1a, 0xdb, 0x91, 0x50, 0x91, 0x47, 0x7d, 0x44, 0xcc, 0xd9, 0x1c, 0x9a, // |...P.G}D....| 53
    0x41, 0xa1, 0x14, 0x30, 0x01, 0x01, 0x17, 0xd5, 0x2c, 0x59, 0x24, 0x0e, // |A..0....,Y$.| 65
    // Answer 2 header: ptr->12, type=25, class=1, ttl=300, rdlen=4
    0xc0, 0x0c, 0x00, 0x19, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, // |.........,..| 77
    // Answer 2 RDATA: flags=49664, protocol=3, algorithm=15, no key
    0xc2, 0x00, 0x03, 0x0f,                                                 // |....|         89
];

// ; <<>> PX query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     PX
//
// ;; ANSWER SECTION:
// example.com.            300    IN     PX     10 example.com. PRMD-example.ADMD-p400.C-it.
// example.com.            300    IN     PX     50 example.net. O-ab.PRMD-net2.ADMDb.C-it.
#[rustfmt::skip]
const M31: [u8; 128] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. PX IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x1a, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=26, class=1, ttl=300, rdlen=33
    0xc0, 0x0c, 0x00, 0x1a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x21, // |.........,.!| 29
    // Answer 1 RDATA: preference=10, example.com. as ptr->12, PRMD-example.ADMD-p400.C-it.
    0x00, 0x0a, 0xc0, 0x0c, 0x0c, 0x50, 0x52, 0x4d, 0x44, 0x2d, 0x65, 0x78, // |.....PRMD-ex| 41
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x09, 0x41, 0x44, 0x4d, 0x44, 0x2d, 0x70, // |ample.ADMD-p| 53
    0x34, 0x30, 0x30, 0x04, 0x43, 0x2d, 0x69, 0x74, 0x00,                   // |400.C-it.|    65
    // Answer 2 header: ptr->12, type=26, class=1, ttl=300, rdlen=42
    0xc0, 0x0c, 0x00, 0x1a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x2a, // |.........,.*| 74
    // Answer 2 RDATA: preference=50, example.net., O-ab.PRMD-net2.ADMDb.C-it.
    0x00, 0x32, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x6e, // |.2.example.n| 86
    0x65, 0x74, 0x00, 0x04, 0x4f, 0x2d, 0x61, 0x62, 0x09, 0x50, 0x52, 0x4d, // |et..O-ab.PRM| 98
    0x44, 0x2d, 0x6e, 0x65, 0x74, 0x32, 0x05, 0x41, 0x44, 0x4d, 0x44, 0x62, // |D-net2.ADMDb| 110
    0x04, 0x43, 0x2d, 0x69, 0x74, 0x00,                                     // |.C-it.|       122
];

// ; <<>> GPOS query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     GPOS
//
// ;; ANSWER SECTION:
// example.com.            300    IN     GPOS   "-32.6882" "116.8652" "10.0"
// example.com.            300    IN     GPOS   "52.3740" "4.8897" "-2"
#[rustfmt::skip]
const M32: [u8; 94] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. GPOS IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x1b, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=27, class=1, ttl=300, rdlen=23
    0xc0, 0x0c, 0x00, 0x1b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x17, // |.........,..| 29
    // Answer 1 RDATA: -32.6882 116.8652 10.0, the example of RFC 1712 section 4
    0x08, 0x2d, 0x33, 0x32, 0x2e, 0x36, 0x38, 0x38, 0x32, 0x08, 0x31, 0x31, // |.-32.6882.11| 41
    0x36, 0x2e, 0x38, 0x36, 0x35, 0x32, 0x04, 0x31, 0x30, 0x2e, 0x30,       // |6.8652.10.0|  53
    // Answer 2 header: ptr->12, type=27, class=1, ttl=300, rdlen=18
    0xc0, 0x0c, 0x00, 0x1b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x12, // |.........,..| 64
    // Answer 2 RDATA: 52.3740 4.8897 -2
    0x07, 0x35, 0x32, 0x2e, 0x33, 0x37, 0x34, 0x30, 0x06, 0x34, 0x2e, 0x38, // |.52.3740.4.8| 76
    0x38, 0x39, 0x37, 0x02, 0x2d, 0x32,                                     // |897.-2|       88
];

// ; <<>> KX query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     KX
//
// ;; ANSWER SECTION:
// example.com.            300    IN     KX     10 kx.example.com.
// example.com.            300    IN     KX     20 kx.example.net.
#[rustfmt::skip]
const M33: [u8; 78] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. KX IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x24, 0x00, 0x01,                                           // |..$..|        24
    // Answer 1 header: ptr->12, type=36, class=1, ttl=300, rdlen=7
    0xc0, 0x0c, 0x00, 0x24, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x07, // |...$.....,..| 29
    // Answer 1 RDATA: preference=10, kx.example.com., compressed to a label and ptr->12
    0x00, 0x0a, 0x02, 0x6b, 0x78, 0xc0, 0x0c,                               // |...kx..|      41
    // Answer 2 header: ptr->12, type=36, class=1, ttl=300, rdlen=18
    0xc0, 0x0c, 0x00, 0x24, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x12, // |...$.....,..| 48
    // Answer 2 RDATA: preference=20, kx.example.net.
    0x00, 0x14, 0x02, 0x6b, 0x78, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, // |...kx.exampl| 60
    0x65, 0x03, 0x6e, 0x65, 0x74, 0x00,                                     // |e.net.|       72
];

// ; <<>> APL query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     APL
//
// ;; ANSWER SECTION:
// example.com.            300    IN     APL    1:192.168.32.0/21 !1:192.168.38.0/28
// example.com.            300    IN     APL    1:224.0.0.0/4 2:ff00::/8
#[rustfmt::skip]
const M34: [u8; 77] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. APL IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x2a, 0x00, 0x01,                                           // |..*..|        24
    // Answer 1 header: ptr->12, type=42, class=1, ttl=300, rdlen=14
    0xc0, 0x0c, 0x00, 0x2a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0e, // |...*.....,..| 29
    // Answer 1 RDATA: 1:192.168.32.0/21 !1:192.168.38.0/28, from RFC 3123 section 8
    0x00, 0x01, 0x15, 0x03, 0xc0, 0xa8, 0x20, 0x00, 0x01, 0x1c, 0x83, 0xc0, // |...... .....| 41
    0xa8, 0x26,                                                             // |.&|           53
    // Answer 2 header: ptr->12, type=42, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x2a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |...*.....,..| 55
    // Answer 2 RDATA: 1:224.0.0.0/4 2:ff00::/8, from RFC 3123 section 8
    0x00, 0x01, 0x04, 0x01, 0xe0, 0x00, 0x02, 0x08, 0x01, 0xff,             // |..........|   67
];

// ; <<>> CSYNC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     CSYNC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     CSYNC  66 3 A NS AAAA
// example.com.            300    IN     CSYNC  2026122901 1 NS
#[rustfmt::skip]
const M35: [u8; 74] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. CSYNC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3e, 0x00, 0x01,                                           // |..>..|        24
    // Answer 1 header: ptr->12, type=62, class=1, ttl=300, rdlen=12
    0xc0, 0x0c, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0c, // |...>.....,..| 29
    // Answer 1 RDATA: 66 3 A NS AAAA, the example of RFC 7477 section 2.1.3
    0x00, 0x00, 0x00, 0x42, 0x00, 0x03, 0x00, 0x04, 0x60, 0x00, 0x00, 0x08, // |...B....`...| 41
    // Answer 2 header: ptr->12, type=62, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x3e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |...>.....,..| 53
    // Answer 2 RDATA: 2026122901 1 NS
    0x78, 0xc4, 0x2e, 0x95, 0x00, 0x01, 0x00, 0x01, 0x20,                   // |x....... |    65
];

// ; <<>> ZONEMD query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     ZONEMD
//
// ;; ANSWER SECTION:
// example.com.            300    IN     ZONEMD 2018031900 1 1 62E6CF51B02E54B9B5F967D547CE43136792901F9F88E637493DAAF4 01C92C279DD10F0EDB1C56F8080211F8480EE306
// example.com.            300    IN     ZONEMD 2018031900 1 2 08CFA1115C7B948C4163A901270395EA226A930CD2CBCF2FA9A5E6EB 85F37C8A4E114D884E66F176EAB121CB02DB7D652E0CC4827E7A3204 F166B47E5613FD27
#[rustfmt::skip]
const M36: [u8; 177] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. ZONEMD IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3f, 0x00, 0x01,                                           // |..?..|        24
    // Answer 1 header: ptr->12, type=63, class=1, ttl=300, rdlen=54
    0xc0, 0x0c, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x36, // |...?.....,.6| 29
    // Answer 1 RDATA: 2018031900 1 1, the SHA-384 digest of RFC 8976 appendix A.3
    0x78, 0x48, 0xb9, 0x1c, 0x01, 0x01, 0x62, 0xe6, 0xcf, 0x51, 0xb0, 0x2e, // |xH....b..Q..| 41
    0x54, 0xb9, 0xb5, 0xf9, 0x67, 0xd5, 0x47, 0xce, 0x43, 0x13, 0x67, 0x92, // |T...g.G.C.g.| 53
    0x90, 0x1f, 0x9f, 0x88, 0xe6, 0x37, 0x49, 0x3d, 0xaa, 0xf4, 0x01, 0xc9, // |.....7I=....| 65
    0x2c, 0x27, 0x9d, 0xd1, 0x0f, 0x0e, 0xdb, 0x1c, 0x56, 0xf8, 0x08, 0x02, // |,'......V...| 77
    0x11, 0xf8, 0x48, 0x0e, 0xe3, 0x06,                                     // |..H...|       89
    // Answer 2 header: ptr->12, type=63, class=1, ttl=300, rdlen=70
    0xc0, 0x0c, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x46, // |...?.....,.F| 95
    // Answer 2 RDATA: 2018031900 1 2, the SHA-512 digest of RFC 8976 appendix A.3
    0x78, 0x48, 0xb9, 0x1c, 0x01, 0x02, 0x08, 0xcf, 0xa1, 0x11, 0x5c, 0x7b, // |xH........\{| 107
    0x94, 0x8c, 0x41, 0x63, 0xa9, 0x01, 0x27, 0x03, 0x95, 0xea, 0x22, 0x6a, // |..Ac..'..."j| 119
    0x93, 0x0c, 0xd2, 0xcb, 0xcf, 0x2f, 0xa9, 0xa5, 0xe6, 0xeb, 0x85, 0xf3, // |...../......| 131
    0x7c, 0x8a, 0x4e, 0x11, 0x4d, 0x88, 0x4e, 0x66, 0xf1, 0x76, 0xea, 0xb1, // ||.N.M.Nf.v..| 143
    0x21, 0xcb, 0x02, 0xdb, 0x7d, 0x65, 0x2e, 0x0c, 0xc4, 0x82, 0x7e, 0x7a, // |!...}e....~z| 155
    0x32, 0x04, 0xf1, 0x66, 0xb4, 0x7e, 0x56, 0x13, 0xfd, 0x27,             // |2..f.~V..'|   167
];

// ; <<>> HIP query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     HIP
//
// ;; ANSWER SECTION:
// example.com.            300    IN     HIP    2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D
// example.com.            300    IN     HIP    2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs1.example.com. rvs2.example.com.
#[rustfmt::skip]
const M37: [u8; 393] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. HIP IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x37, 0x00, 0x01,                                           // |..7..|        24
    // Answer 1 header: ptr->12, type=55, class=1, ttl=300, rdlen=152
    0xc0, 0x0c, 0x00, 0x37, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x98, // |...7.....,..| 29
    // Answer 1 RDATA: RSA key, the HIT and the key of RFC 8005 section 7
    0x10, 0x02, 0x00, 0x84, 0x20, 0x01, 0x00, 0x10, 0x7b, 0x1a, 0x74, 0xdf, // |.... ...{.t.| 41
    0x36, 0x56, 0x39, 0xcc, 0x39, 0xf1, 0xd5, 0x78, 0x03, 0x01, 0x00, 0x01, // |6V9.9..x....| 53
    0xb7, 0x71, 0xca, 0x13, 0x6e, 0x4a, 0xeb, 0x5c, 0xe4, 0x43, 0x33, 0xc5, // |.q..nJ.\.C3.| 65
    0x3b, 0x3d, 0x2c, 0x13, 0xc2, 0x22, 0x43, 0x85, 0x1f, 0xc7, 0x08, 0xbc, // |;=,.."C.....| 77
    0xce, 0x29, 0xf7, 0xe2, 0xeb, 0x57, 0x87, 0xb5, 0xf5, 0x6c, 0xca, 0xd3, // |.)...W...l..| 89
    0x4f, 0x82, 0x23, 0xac, 0xc1, 0x09, 0x04, 0xdd, 0xb5, 0x6b, 0x2e, 0xc4, // |O.#......k..| 101
    0xa6, 0xd6, 0x23, 0x2f, 0x3b, 0x50, 0xea, 0x09, 0x4f, 0x09, 0x14, 0xb3, // |..#/;P..O...| 113
    0xb9, 0x41, 0xbb, 0xe5, 0x29, 0xaf, 0x58, 0x2c, 0x36, 0xbb, 0xad, 0xef, // |.A..).X,6...| 125
    0xda, 0xf2, 0xad, 0xaf, 0x9b, 0x49, 0x11, 0x90, 0x6f, 0x5b, 0x25, 0x22, // |.....I..o[%"| 137
    0x60, 0x3c, 0x61, 0x52, 0x72, 0xb8, 0x80, 0xec, 0x8f, 0xb9, 0x30, 0xcc, // |`<aRr.....0.| 149
    0x6e, 0xe3, 0x9c, 0x44, 0x4d, 0xaa, 0x75, 0xb1, 0x67, 0x8f, 0x00, 0x5a, // |n..DM.u.g..Z| 161
    0x4b, 0x24, 0x99, 0xd1, 0xda, 0x54, 0x33, 0xf8, 0x05, 0xc7, 0xa5, 0xad, // |K$...T3.....| 173
    0x32, 0x37, 0xac, 0xc5, 0xdd, 0x5c, 0x5e, 0x43,                         // |27...\^C|     185
    // Answer 2 header: ptr->12, type=55, class=1, ttl=300, rdlen=188
    0xc0, 0x0c, 0x00, 0x37, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0xbc, // |...7.....,..| 193
    // Answer 2 RDATA: the same, then rvs1.example.com. and rvs2.example.com.
    0x10, 0x02, 0x00, 0x84, 0x20, 0x01, 0x00, 0x10, 0x7b, 0x1a, 0x74, 0xdf, // |.... ...{.t.| 205
    0x36, 0x56, 0x39, 0xcc, 0x39, 0xf1, 0xd5, 0x78, 0x03, 0x01, 0x00, 0x01, // |6V9.9..x....| 217
    0xb7, 0x71, 0xca, 0x13, 0x6e, 0x4a, 0xeb, 0x5c, 0xe4, 0x43, 0x33, 0xc5, // |.q..nJ.\.C3.| 229
    0x3b, 0x3d, 0x2c, 0x13, 0xc2, 0x22, 0x43, 0x85, 0x1f, 0xc7, 0x08, 0xbc, // |;=,.."C.....| 241
    0xce, 0x29, 0xf7, 0xe2, 0xeb, 0x57, 0x87, 0xb5, 0xf5, 0x6c, 0xca, 0xd3, // |.)...W...l..| 253
    0x4f, 0x82, 0x23, 0xac, 0xc1, 0x09, 0x04, 0xdd, 0xb5, 0x6b, 0x2e, 0xc4, // |O.#......k..| 265
    0xa6, 0xd6, 0x23, 0x2f, 0x3b, 0x50, 0xea, 0x09, 0x4f, 0x09, 0x14, 0xb3, // |..#/;P..O...| 277
    0xb9, 0x41, 0xbb, 0xe5, 0x29, 0xaf, 0x58, 0x2c, 0x36, 0xbb, 0xad, 0xef, // |.A..).X,6...| 289
    0xda, 0xf2, 0xad, 0xaf, 0x9b, 0x49, 0x11, 0x90, 0x6f, 0x5b, 0x25, 0x22, // |.....I..o[%"| 301
    0x60, 0x3c, 0x61, 0x52, 0x72, 0xb8, 0x80, 0xec, 0x8f, 0xb9, 0x30, 0xcc, // |`<aRr.....0.| 313
    0x6e, 0xe3, 0x9c, 0x44, 0x4d, 0xaa, 0x75, 0xb1, 0x67, 0x8f, 0x00, 0x5a, // |n..DM.u.g..Z| 325
    0x4b, 0x24, 0x99, 0xd1, 0xda, 0x54, 0x33, 0xf8, 0x05, 0xc7, 0xa5, 0xad, // |K$...T3.....| 337
    0x32, 0x37, 0xac, 0xc5, 0xdd, 0x5c, 0x5e, 0x43, 0x04, 0x72, 0x76, 0x73, // |27...\^C.rvs| 349
    0x31, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, // |1.example.co| 361
    0x6d, 0x00, 0x04, 0x72, 0x76, 0x73, 0x32, 0x07, 0x65, 0x78, 0x61, 0x6d, // |m..rvs2.exam| 373
    0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,                         // |ple.com.|     385
];

// ; <<>> DSYNC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DSYNC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DSYNC  CDS NOTIFY 5359 cds-scanner.example.net.
// example.com.            300    IN     DSYNC  CSYNC NOTIFY 5360 csync-scanner.example.net.
#[rustfmt::skip]
const M38: [u8; 104] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DSYNC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x42, 0x00, 0x01,                                           // |..B..|        24
    // Answer 1 header: ptr->12, type=66, class=1, ttl=300, rdlen=30
    0xc0, 0x0c, 0x00, 0x42, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1e, // |...B.....,..| 29
    // Answer 1 RDATA: CDS NOTIFY 5359 cds-scanner.example.net.
    0x00, 0x3b, 0x01, 0x14, 0xef, 0x0b, 0x63, 0x64, 0x73, 0x2d, 0x73, 0x63, // |.;....cds-sc| 41
    0x61, 0x6e, 0x6e, 0x65, 0x72, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, // |anner.exampl| 53
    0x65, 0x03, 0x6e, 0x65, 0x74, 0x00,                                     // |e.net.|       65
    // Answer 2 header: ptr->12, type=66, class=1, ttl=300, rdlen=21
    0xc0, 0x0c, 0x00, 0x42, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x15, // |...B.....,..| 71
    // Answer 2 RDATA: CSYNC NOTIFY 5360 csync-scanner.example.net., compressed to a label and ptr->58
    0x00, 0x3e, 0x01, 0x14, 0xf0, 0x0d, 0x63, 0x73, 0x79, 0x6e, 0x63, 0x2d, // |.>....csync-| 83
    0x73, 0x63, 0x61, 0x6e, 0x6e, 0x65, 0x72, 0xc0, 0x3a,                   // |scanner.:|    95
];

// ; <<>> NID query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NID
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NID    10 14:4fff:ff20:ee64
// example.com.            300    IN     NID    20 15:5fff:ff21:ee65
#[rustfmt::skip]
const M39: [u8; 73] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NID IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x68, 0x00, 0x01,                                           // |..h..|        24
    // Answer 1 header: ptr->12, type=104, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x68, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |...h.....,..| 29
    // Answer 1 RDATA: preference=10, 0014:4fff:ff20:ee64
    0x00, 0x0a, 0x00, 0x14, 0x4f, 0xff, 0xff, 0x20, 0xee, 0x64,             // |....O.. .d|   41
    // Answer 2 header: ptr->12, type=104, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x68, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |...h.....,..| 51
    // Answer 2 RDATA: preference=20, 0015:5fff:ff21:ee65
    0x00, 0x14, 0x00, 0x15, 0x5f, 0xff, 0xff, 0x21, 0xee, 0x65,             // |...._..!.e|   63
];

// ; <<>> L32 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     L32
//
// ;; ANSWER SECTION:
// example.com.            300    IN     L32    10 10.1.2.0
// example.com.            300    IN     L32    20 10.1.4.0
#[rustfmt::skip]
const M40: [u8; 65] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. L32 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x69, 0x00, 0x01,                                           // |..i..|        24
    // Answer 1 header: ptr->12, type=105, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x69, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...i.....,..| 29
    // Answer 1 RDATA: preference=10, 10.1.2.0
    0x00, 0x0a, 0x0a, 0x01, 0x02, 0x00,                                     // |......|       41
    // Answer 2 header: ptr->12, type=105, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x69, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...i.....,..| 47
    // Answer 2 RDATA: preference=20, 10.1.4.0
    0x00, 0x14, 0x0a, 0x01, 0x04, 0x00,                                     // |......|       59
];

// ; <<>> L64 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     L64
//
// ;; ANSWER SECTION:
// example.com.            300    IN     L64    10 2001:db8:1140:1000
// example.com.            300    IN     L64    20 2001:db8:2140:2000
#[rustfmt::skip]
const M41: [u8; 73] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. L64 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x6a, 0x00, 0x01,                                           // |..j..|        24
    // Answer 1 header: ptr->12, type=106, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x6a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |...j.....,..| 29
    // Answer 1 RDATA: preference=10, 2001:0db8:1140:1000
    0x00, 0x0a, 0x20, 0x01, 0x0d, 0xb8, 0x11, 0x40, 0x10, 0x00,             // |.. ....@..|   41
    // Answer 2 header: ptr->12, type=106, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x6a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |...j.....,..| 51
    // Answer 2 RDATA: preference=20, 2001:0db8:2140:2000
    0x00, 0x14, 0x20, 0x01, 0x0d, 0xb8, 0x21, 0x40, 0x20, 0x00,             // |.. ...!@ .|   63
];

// ; <<>> LP query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     LP
//
// ;; ANSWER SECTION:
// example.com.            300    IN     LP     10 l64-subnet1.example.com.
// example.com.            300    IN     LP     20 l32-subnet1.example.com.
#[rustfmt::skip]
const M42: [u8; 96] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. LP IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x6b, 0x00, 0x01,                                           // |..k..|        24
    // Answer 1 header: ptr->12, type=107, class=1, ttl=300, rdlen=27
    0xc0, 0x0c, 0x00, 0x6b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x1b, // |...k.....,..| 29
    // Answer 1 RDATA: preference=10, l64-subnet1.example.com.
    0x00, 0x0a, 0x0b, 0x6c, 0x36, 0x34, 0x2d, 0x73, 0x75, 0x62, 0x6e, 0x65, // |...l64-subne| 41
    0x74, 0x31, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, // |t1.example.c| 53
    0x6f, 0x6d, 0x00,                                                       // |om.|          65
    // Answer 2 header: ptr->12, type=107, class=1, ttl=300, rdlen=16
    0xc0, 0x0c, 0x00, 0x6b, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, // |...k.....,..| 68
    // Answer 2 RDATA: preference=20, l32-subnet1.example.com., compressed to a label and ptr->12
    0x00, 0x14, 0x0b, 0x6c, 0x33, 0x32, 0x2d, 0x73, 0x75, 0x62, 0x6e, 0x65, // |...l32-subne| 80
    0x74, 0x31, 0xc0, 0x0c,                                                 // |t1..|         92
];

// ; <<>> EUI48 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     EUI48
//
// ;; ANSWER SECTION:
// example.com.            300    IN     EUI48  00-00-5e-00-53-2a
// example.com.            300    IN     EUI48  00-00-5e-00-53-2b
#[rustfmt::skip]
const M43: [u8; 65] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. EUI48 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x6c, 0x00, 0x01,                                           // |..l..|        24
    // Answer 1 header: ptr->12, type=108, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x6c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...l.....,..| 29
    // Answer 1 RDATA: 00-00-5e-00-53-2a
    0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a,                                     // |..^.S*|       41
    // Answer 2 header: ptr->12, type=108, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x6c, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...l.....,..| 47
    // Answer 2 RDATA: 00-00-5e-00-53-2b
    0x00, 0x00, 0x5e, 0x00, 0x53, 0x2b,                                     // |..^.S+|       59
];

// ; <<>> EUI64 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     EUI64
//
// ;; ANSWER SECTION:
// example.com.            300    IN     EUI64  00-00-5e-ef-10-00-00-2a
// example.com.            300    IN     EUI64  00-00-5e-ef-10-00-00-2b
#[rustfmt::skip]
const M44: [u8; 69] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. EUI64 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x6d, 0x00, 0x01,                                           // |..m..|        24
    // Answer 1 header: ptr->12, type=109, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x6d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |...m.....,..| 29
    // Answer 1 RDATA: 00-00-5e-ef-10-00-00-2a
    0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2a,                         // |..^....*|     41
    // Answer 2 header: ptr->12, type=109, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x6d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |...m.....,..| 49
    // Answer 2 RDATA: 00-00-5e-ef-10-00-00-2b
    0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2b,                         // |..^....+|     61
];

// ; <<>> RESINFO query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     RESINFO
//
// ;; ANSWER SECTION:
// example.com.            300    IN     RESINFO "qnamemin" "exterr=15-17" "infourl=https://resolver.example.com/guide"
// example.com.            300    IN     RESINFO "qnamemin" "temp-hint=1"
#[rustfmt::skip]
const M45: [u8; 139] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. RESINFO IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x05, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=261, class=1, ttl=300, rdlen=65
    0xc0, 0x0c, 0x01, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x41, // |.........,.A| 29
    // Answer 1 RDATA: qnamemin exterr=15-17 infourl=https://resolver.example.com/guide, the example of RFC 9606 section 6
    0x08, 0x71, 0x6e, 0x61, 0x6d, 0x65, 0x6d, 0x69, 0x6e, 0x0c, 0x65, 0x78, // |.qnamemin.ex| 41
    0x74, 0x65, 0x72, 0x72, 0x3d, 0x31, 0x35, 0x2d, 0x31, 0x37, 0x2a, 0x69, // |terr=15-17*i| 53
    0x6e, 0x66, 0x6f, 0x75, 0x72, 0x6c, 0x3d, 0x68, 0x74, 0x74, 0x70, 0x73, // |nfourl=https| 65
    0x3a, 0x2f, 0x2f, 0x72, 0x65, 0x73, 0x6f, 0x6c, 0x76, 0x65, 0x72, 0x2e, // |://resolver.| 77
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, // |example.com/| 89
    0x67, 0x75, 0x69, 0x64, 0x65,                                           // |guide|        101
    // Answer 2 header: ptr->12, type=261, class=1, ttl=300, rdlen=21
    0xc0, 0x0c, 0x01, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x15, // |.........,..| 106
    // Answer 2 RDATA: qnamemin temp-hint=1
    0x08, 0x71, 0x6e, 0x61, 0x6d, 0x65, 0x6d, 0x69, 0x6e, 0x0b, 0x74, 0x65, // |.qnamemin.te| 118
    0x6d, 0x70, 0x2d, 0x68, 0x69, 0x6e, 0x74, 0x3d, 0x31,                   // |mp-hint=1|    130
];

// ; <<>> X25 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     X25
//
// ;; ANSWER SECTION:
// example.com.            300    IN     X25    "311061700956"
// example.com.            300    IN     X25    "234219200300"
#[rustfmt::skip]
const M46: [u8; 79] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. X25 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x13, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=19, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x00, 0x13, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |.........,..| 29
    // Answer 1 RDATA: 311061700956, the example of RFC 1183 section 3.1
    0x0c, 0x33, 0x31, 0x31, 0x30, 0x36, 0x31, 0x37, 0x30, 0x30, 0x39, 0x35, // |.31106170095| 41
    0x36,                                                                   // |6|            53
    // Answer 2 header: ptr->12, type=19, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x00, 0x13, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |.........,..| 54
    // Answer 2 RDATA: 234219200300
    0x0c, 0x32, 0x33, 0x34, 0x32, 0x31, 0x39, 0x32, 0x30, 0x30, 0x33, 0x30, // |.23421920030| 66
    0x30,                                                                   // |0|            78
];

// ; <<>> ISDN query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     ISDN
//
// ;; ANSWER SECTION:
// example.com.            300    IN     ISDN   "150862028003217"
// example.com.            300    IN     ISDN   "150862028003217" "004"
#[rustfmt::skip]
const M47: [u8; 89] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. ISDN IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x14, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=20, class=1, ttl=300, rdlen=16
    0xc0, 0x0c, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, // |.........,..| 29
    // Answer 1 RDATA: 150862028003217, the first example of RFC 1183 section 3.2
    0x0f, 0x31, 0x35, 0x30, 0x38, 0x36, 0x32, 0x30, 0x32, 0x38, 0x30, 0x30, // |.15086202800| 41
    0x33, 0x32, 0x31, 0x37,                                                 // |3217|         53
    // Answer 2 header: ptr->12, type=20, class=1, ttl=300, rdlen=20
    0xc0, 0x0c, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x14, // |.........,..| 57
    // Answer 2 RDATA: 150862028003217 004, the second example of RFC 1183 section 3.2
    0x0f, 0x31, 0x35, 0x30, 0x38, 0x36, 0x32, 0x30, 0x32, 0x38, 0x30, 0x30, // |.15086202800| 69
    0x33, 0x32, 0x31, 0x37, 0x03, 0x30, 0x30, 0x34,                         // |3217.004|     81
];

// ; <<>> RT query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     RT
//
// ;; ANSWER SECTION:
// example.com.            300    IN     RT     2 relay.example.com.
// example.com.            300    IN     RT     10 net.example.com.
#[rustfmt::skip]
const M48: [u8; 82] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. RT IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x15, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=21, class=1, ttl=300, rdlen=21
    0xc0, 0x0c, 0x00, 0x15, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x15, // |.........,..| 29
    // Answer 1 RDATA: 2 relay.example.com.
    0x00, 0x02, 0x05, 0x72, 0x65, 0x6c, 0x61, 0x79, 0x07, 0x65, 0x78, 0x61, // |...relay.exa| 41
    0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,                   // |mple.com.|    53
    // Answer 2 header: ptr->12, type=21, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x15, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |.........,..| 62
    // Answer 2 RDATA: 10 net.example.com., compressed to a pointer to the question
    0x00, 0x0a, 0x03, 0x6e, 0x65, 0x74, 0xc0, 0x0c,                         // |...net..|     74
];

// ; <<>> NSAP-PTR query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NSAP-PTR
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NSAP-PTR foo.example.com.
// example.com.            300    IN     NSAP-PTR bar.example.com.
#[rustfmt::skip]
const M49: [u8; 76] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NSAP-PTR IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x17, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=23, class=1, ttl=300, rdlen=17
    0xc0, 0x0c, 0x00, 0x17, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x11, // |.........,..| 29
    // Answer 1 RDATA: foo.example.com.
    0x03, 0x66, 0x6f, 0x6f, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, // |.foo.example| 41
    0x03, 0x63, 0x6f, 0x6d, 0x00,                                           // |.com.|        53
    // Answer 2 header: ptr->12, type=23, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x17, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |.........,..| 58
    // Answer 2 RDATA: bar.example.com., compressed to a pointer to the question
    0x03, 0x62, 0x61, 0x72, 0xc0, 0x0c,                                     // |.bar..|       70
];

// ; <<>> SIG query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SIG
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SIG    A 15 2 300 20261230100000 20261230095500 12345 example.com. AQID
// example.com.            300    IN     SIG    TXT 15 2 600 20261230100000 20261230095500 12345 example.com. BAUG
#[rustfmt::skip]
const M50: [u8; 99] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SIG IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x18, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=24, class=1, ttl=300, rdlen=23
    0xc0, 0x0c, 0x00, 0x18, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x17, // |.........,..| 29
    // Answer 1 RDATA: A 15 2 300 20261230100000 20261230095500 12345 example.com. AQID, the signer compressed to a pointer to the question
    0x00, 0x01, 0x0f, 0x02, 0x00, 0x00, 0x01, 0x2c, 0x6b, 0x34, 0xd6, 0x20, // |.......,k4. | 41
    0x6b, 0x34, 0xd4, 0xf4, 0x30, 0x39, 0xc0, 0x0c, 0x01, 0x02, 0x03,       // |k4..09.....|  53
    // Answer 2 header: ptr->12, type=24, class=1, ttl=300, rdlen=23
    0xc0, 0x0c, 0x00, 0x18, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x17, // |.........,..| 64
    // Answer 2 RDATA: TXT 15 2 600 20261230100000 20261230095500 12345 example.com. BAUG
    0x00, 0x10, 0x0f, 0x02, 0x00, 0x00, 0x02, 0x58, 0x6b, 0x34, 0xd6, 0x20, // |.......Xk4. | 76
    0x6b, 0x34, 0xd4, 0xf4, 0x30, 0x39, 0xc0, 0x0c, 0x04, 0x05, 0x06,       // |k4..09.....|  88
];

// ; <<>> NXT query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NXT
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NXT    big.example.com. A MX SIG NXT
// example.com.            300    IN     NXT    store.example.com. NXT
#[rustfmt::skip]
const M51: [u8; 86] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NXT IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x1e, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=30, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |.........,..| 29
    // Answer 1 RDATA: big.example.com. A MX SIG NXT, the next domain name compressed to a pointer to the question
    0x03, 0x62, 0x69, 0x67, 0xc0, 0x0c, 0x40, 0x01, 0x00, 0x82,             // |.big..@...|   41
    // Answer 2 header: ptr->12, type=30, class=1, ttl=300, rdlen=23
    0xc0, 0x0c, 0x00, 0x1e, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x17, // |.........,..| 51
    // Answer 2 RDATA: store.example.com. NXT
    0x05, 0x73, 0x74, 0x6f, 0x72, 0x65, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, // |.store.examp| 63
    0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x00, 0x00, 0x02,       // |le.com.....|  75
];

// ; <<>> A6 query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     A6
//
// ;; ANSWER SECTION:
// example.com.            300    IN     A6     64 ::1234:5678:9abc:def0 subnet-1.example.com.
// example.com.            300    IN     A6     0 2001:db8::1
#[rustfmt::skip]
const M52: [u8; 90] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. A6 IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x26, 0x00, 0x01,                                           // |..&..|        24
    // Answer 1 header: ptr->12, type=38, class=1, ttl=300, rdlen=20
    0xc0, 0x0c, 0x00, 0x26, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x14, // |...&.....,..| 29
    // Answer 1 RDATA: 64 ::1234:5678:9abc:def0 subnet-1.example.com., the prefix name compressed to a pointer to the question
    0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x08, 0x73, 0x75, // |@.4Vx.....su| 41
    0x62, 0x6e, 0x65, 0x74, 0x2d, 0x31, 0xc0, 0x0c,                         // |bnet-1..|     53
    // Answer 2 header: ptr->12, type=38, class=1, ttl=300, rdlen=17
    0xc0, 0x0c, 0x00, 0x26, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x11, // |...&.....,..| 61
    // Answer 2 RDATA: 0 2001:db8::1
    0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // |. ..........| 73
    0x00, 0x00, 0x00, 0x00, 0x01,                                           // |.....|        85
];

// ; <<>> AMTRELAY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     AMTRELAY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     AMTRELAY 10 0 1 203.0.113.15
// example.com.            300    IN     AMTRELAY 128 1 3 amtrelays.example.com.
#[rustfmt::skip]
const M53: [u8; 73] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. AMTRELAY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x04, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=260, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x01, 0x04, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |.........,..| 29
    // Answer 1 RDATA: 10 0 1 203.0.113.15, an example of RFC 8777 section 4.3.2
    0x0a, 0x01, 0xcb, 0x00, 0x71, 0x0f,                                     // |....q.|       41
    // Answer 2 header: ptr->12, type=260, class=1, ttl=300, rdlen=14
    0xc0, 0x0c, 0x01, 0x04, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0e, // |.........,..| 47
    // Answer 2 RDATA: 128 1 3 amtrelays.example.com., the relay compressed to a pointer to the question
    0x80, 0x83, 0x09, 0x61, 0x6d, 0x74, 0x72, 0x65, 0x6c, 0x61, 0x79, 0x73, // |...amtrelays| 59
    0xc0, 0x0c,                                                             // |..|           71
];

// ; <<>> HHIT query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     HHIT
//
// ;; ANSWER SECTION:
// example.com.            300    IN     HHIT   gxBpMDAwQSAwMDE0QgEC
// example.com.            300    IN     HHIT   gxFpMDAwQSAwMDE1QgME
#[rustfmt::skip]
const M54: [u8; 83] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. HHIT IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x43, 0x00, 0x01,                                           // |..C..|        24
    // Answer 1 header: ptr->12, type=67, class=1, ttl=300, rdlen=15
    0xc0, 0x0c, 0x00, 0x43, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0f, // |...C.....,..| 29
    // Answer 1 RDATA: the CBOR array [16, "000A 0014", h'0102']
    0x83, 0x10, 0x69, 0x30, 0x30, 0x30, 0x41, 0x20, 0x30, 0x30, 0x31, 0x34, // |..i000A 0014| 41
    0x42, 0x01, 0x02,                                                       // |B..|          53
    // Answer 2 header: ptr->12, type=67, class=1, ttl=300, rdlen=15
    0xc0, 0x0c, 0x00, 0x43, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0f, // |...C.....,..| 56
    // Answer 2 RDATA: the CBOR array [17, "000A 0015", h'0304']
    0x83, 0x11, 0x69, 0x30, 0x30, 0x30, 0x41, 0x20, 0x30, 0x30, 0x31, 0x35, // |..i000A 0015| 68
    0x42, 0x03, 0x04,                                                       // |B..|          80
];

// ; <<>> BRID query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     BRID
//
// ;; ANSWER SECTION:
// example.com.            300    IN     BRID   ogABAYGCAUEB
// example.com.            300    IN     BRID   ogACAYGCBEEC
#[rustfmt::skip]
const M55: [u8; 71] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. BRID IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x44, 0x00, 0x01,                                           // |..D..|        24
    // Answer 1 header: ptr->12, type=68, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x44, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |...D.....,..| 29
    // Answer 1 RDATA: the CBOR map {0: 1, 1: [[1, h'01']]}
    0xa2, 0x00, 0x01, 0x01, 0x81, 0x82, 0x01, 0x41, 0x01,                   // |.......A.|    41
    // Answer 2 header: ptr->12, type=68, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x44, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |...D.....,..| 50
    // Answer 2 RDATA: the CBOR map {0: 2, 1: [[4, h'02']]}
    0xa2, 0x00, 0x02, 0x01, 0x81, 0x82, 0x04, 0x41, 0x02,                   // |.......A.|    62
];

// ; <<>> DLV query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DLV
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DLV    12345 15 253 01020304
// example.com.            300    IN     DLV    54321 13 253 0506070809
#[rustfmt::skip]
const M56: [u8; 70] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DLV IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x80, 0x01, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=32769, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x80, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |.........,..| 29
    // Answer 1 RDATA: 12345 15 253 01020304
    0x30, 0x39, 0x0f, 0xfd, 0x01, 0x02, 0x03, 0x04,                         // |09......|     41
    // Answer 2 header: ptr->12, type=32769, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x80, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |.........,..| 49
    // Answer 2 RDATA: 54321 13 253 0506070809
    0xd4, 0x31, 0x0d, 0xfd, 0x05, 0x06, 0x07, 0x08, 0x09,                   // |.1.......|    61
];

// ; <<>> EID query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     EID
//
// ;; ANSWER SECTION:
// example.com.            300    IN     EID    E32C6F78163A9348
// example.com.            300    IN     EID    0102030405060708
#[rustfmt::skip]
const M57: [u8; 69] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. EID IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x1f, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=31, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x1f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |.........,..| 29
    // Answer 1 RDATA: E32C6F78163A9348, the first example of draft-ietf-nimrod-dns-01 section 3
    0xe3, 0x2c, 0x6f, 0x78, 0x16, 0x3a, 0x93, 0x48,                         // |.,ox.:.H|     41
    // Answer 2 header: ptr->12, type=31, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x1f, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |.........,..| 49
    // Answer 2 RDATA: 0102030405060708
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,                         // |........|     61
];

// ; <<>> NIMLOC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NIMLOC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NIMLOC 32251A030067
// example.com.            300    IN     NIMLOC 75234159EAC457800920
#[rustfmt::skip]
const M58: [u8; 69] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NIMLOC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x20, 0x00, 0x01,                                           // |.. ..|        24
    // Answer 1 header: ptr->12, type=32, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |... .....,..| 29
    // Answer 1 RDATA: 32251A030067, the first example of draft-ietf-nimrod-dns-01 section 3
    0x32, 0x25, 0x1a, 0x03, 0x00, 0x67,                                     // |2%...g|       41
    // Answer 2 header: ptr->12, type=32, class=1, ttl=300, rdlen=10
    0xc0, 0x0c, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0a, // |... .....,..| 47
    // Answer 2 RDATA: 75234159EAC457800920, the third example there
    0x75, 0x23, 0x41, 0x59, 0xea, 0xc4, 0x57, 0x80, 0x09, 0x20,             // |u#AY..W.. |   59
];

// ; <<>> ATMA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     ATMA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     ATMA   39246f000e7c9c03120001000100001234567800
// example.com.            300    IN     ATMA   +3584001234567
#[rustfmt::skip]
const M59: [u8; 88] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. ATMA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x22, 0x00, 0x01,                                           // |.."..|        24
    // Answer 1 header: ptr->12, type=34, class=1, ttl=300, rdlen=21
    0xc0, 0x0c, 0x00, 0x22, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x15, // |...".....,..| 29
    // Answer 1 RDATA: the AESA of salmon.data.example.com., an example of AF-DANS-0152.000 section 4.6
    0x00, 0x39, 0x24, 0x6f, 0x00, 0x0e, 0x7c, 0x9c, 0x03, 0x12, 0x00, 0x01, // |.9$o..|.....| 41
    0x00, 0x01, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x00,                   // |.....4Vx.|    53
    // Answer 2 header: ptr->12, type=34, class=1, ttl=300, rdlen=14
    0xc0, 0x0c, 0x00, 0x22, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0e, // |...".....,..| 62
    // Answer 2 RDATA: the E.164 number +358.400.1234567 of AF-DANS-0152.000 section 4.6
    0x01, 0x33, 0x35, 0x38, 0x34, 0x30, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, // |.35840012345| 74
    0x36, 0x37,                                                             // |67|           86
];

// ; <<>> SINK query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     SINK
//
// ;; ANSWER SECTION:
// example.com.            300    IN     SINK   66 1 A3RhZwV2YWx1ZQ==
// example.com.            300    IN     SINK   64 0
#[rustfmt::skip]
const M60: [u8; 67] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. SINK IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x28, 0x00, 0x01,                                           // |..(..|        24
    // Answer 1 header: ptr->12, type=40, class=1, ttl=300, rdlen=12
    0xc0, 0x0c, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0c, // |...(.....,..| 29
    // Answer 1 RDATA: coding 66, text tagged data, subcoding 1, ASCII, and the tag "tag" with the text "value"
    0x42, 0x01, 0x03, 0x74, 0x61, 0x67, 0x05, 0x76, 0x61, 0x6c, 0x75, 0x65, // |B..tag.value| 41
    // Answer 2 header: ptr->12, type=40, class=1, ttl=300, rdlen=2
    0xc0, 0x0c, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x02, // |...(.....,..| 53
    // Answer 2 RDATA: coding 64, DNS records, subcoding 0, and no record
    0x40, 0x00,                                                             // |@.|           65
];

// ; <<>> NINFO query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     NINFO
//
// ;; ANSWER SECTION:
// example.com.            300    IN     NINFO  "closed" " until 9am"
// example.com.            300    IN     NINFO  "open"
#[rustfmt::skip]
const M61: [u8; 76] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. NINFO IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x38, 0x00, 0x01,                                           // |..8..|        24
    // Answer 1 header: ptr->12, type=56, class=1, ttl=300, rdlen=18
    0xc0, 0x0c, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x12, // |...8.....,..| 29
    // Answer 1 RDATA: "closed" " until 9am"
    0x06, 0x63, 0x6c, 0x6f, 0x73, 0x65, 0x64, 0x0a, 0x20, 0x75, 0x6e, 0x74, // |.closed. unt| 41
    0x69, 0x6c, 0x20, 0x39, 0x61, 0x6d,                                     // |il 9am|       53
    // Answer 2 header: ptr->12, type=56, class=1, ttl=300, rdlen=5
    0xc0, 0x0c, 0x00, 0x38, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x05, // |...8.....,..| 59
    // Answer 2 RDATA: "open"
    0x04, 0x6f, 0x70, 0x65, 0x6e,                                           // |.open|        71
];

// ; <<>> AVC query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     AVC
//
// ;; ANSWER SECTION:
// example.com.            300    IN     AVC    "app-name:example" "|app-class:OAM"
// example.com.            300    IN     AVC    "app-class:VO"
#[rustfmt::skip]
const M62: [u8; 98] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. AVC IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x02, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=258, class=1, ttl=300, rdlen=32
    0xc0, 0x0c, 0x01, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x20, // |.........,. | 29
    // Answer 1 RDATA: "app-name:example" "|app-class:OAM"
    0x10, 0x61, 0x70, 0x70, 0x2d, 0x6e, 0x61, 0x6d, 0x65, 0x3a, 0x65, 0x78, // |.app-name:ex| 41
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x0e, 0x7c, 0x61, 0x70, 0x70, 0x2d, 0x63, // |ample.|app-c| 53
    0x6c, 0x61, 0x73, 0x73, 0x3a, 0x4f, 0x41, 0x4d,                         // |lass:OAM|     65
    // Answer 2 header: ptr->12, type=258, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x01, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |.........,..| 73
    // Answer 2 RDATA: "app-class:VO"
    0x0c, 0x61, 0x70, 0x70, 0x2d, 0x63, 0x6c, 0x61, 0x73, 0x73, 0x3a, 0x56, // |.app-class:V| 85
    0x4f,                                                                   // |O|            97
];

// ; <<>> WALLET query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     WALLET
//
// ;; ANSWER SECTION:
// example.com.            300    IN     WALLET "BTC" "bc1qexample"
// example.com.            300    IN     WALLET "ETH" "0x00000000"
#[rustfmt::skip]
const M63: [u8; 84] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. WALLET IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x06, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=262, class=1, ttl=300, rdlen=16
    0xc0, 0x0c, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x10, // |.........,..| 29
    // Answer 1 RDATA: "BTC" "bc1qexample"
    0x03, 0x42, 0x54, 0x43, 0x0b, 0x62, 0x63, 0x31, 0x71, 0x65, 0x78, 0x61, // |.BTC.bc1qexa| 41
    0x6d, 0x70, 0x6c, 0x65,                                                 // |mple|         53
    // Answer 2 header: ptr->12, type=262, class=1, ttl=300, rdlen=15
    0xc0, 0x0c, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0f, // |.........,..| 57
    // Answer 2 RDATA: "ETH" "0x00000000"
    0x03, 0x45, 0x54, 0x48, 0x0a, 0x30, 0x78, 0x30, 0x30, 0x30, 0x30, 0x30, // |.ETH.0x00000| 69
    0x30, 0x30, 0x30,                                                       // |000|          81
];

// ; <<>> RKEY query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     RKEY
//
// ;; ANSWER SECTION:
// example.com.            300    IN     RKEY   0 1 15 AQIDBA==
// example.com.            300    IN     RKEY   0 1 13 BQYHCAk=
#[rustfmt::skip]
const M64: [u8; 70] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. RKEY IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x39, 0x00, 0x01,                                           // |..9..|        24
    // Answer 1 header: ptr->12, type=57, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x00, 0x39, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |...9.....,..| 29
    // Answer 1 RDATA: 0 1 15 AQIDBA==
    0x00, 0x00, 0x01, 0x0f, 0x01, 0x02, 0x03, 0x04,                         // |........|     41
    // Answer 2 header: ptr->12, type=57, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x00, 0x39, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |...9.....,..| 49
    // Answer 2 RDATA: 0 1 13 BQYHCAk=
    0x00, 0x00, 0x01, 0x0d, 0x05, 0x06, 0x07, 0x08, 0x09,                   // |.........|    61
];

// ; <<>> TALINK query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     TALINK
//
// ;; ANSWER SECTION:
// example.com.            300    IN     TALINK . h2.example.com.
// example.com.            300    IN     TALINK h2.example.com. h3.example.com.
#[rustfmt::skip]
const M65: [u8; 91] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. TALINK IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x3a, 0x00, 0x01,                                           // |..:..|        24
    // Answer 1 header: ptr->12, type=58, class=1, ttl=300, rdlen=6
    0xc0, 0x0c, 0x00, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x06, // |...:.....,..| 29
    // Answer 1 RDATA: . h2.example.com., the first element of a list, the second name compressed to a pointer to the question
    0x00, 0x02, 0x68, 0x32, 0xc0, 0x0c,                                     // |..h2..|       41
    // Answer 2 header: ptr->12, type=58, class=1, ttl=300, rdlen=32
    0xc0, 0x0c, 0x00, 0x3a, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x20, // |...:.....,. | 47
    // Answer 2 RDATA: h2.example.com. h3.example.com.
    0x02, 0x68, 0x32, 0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, // |.h2.example.| 59
    0x63, 0x6f, 0x6d, 0x00, 0x02, 0x68, 0x33, 0x07, 0x65, 0x78, 0x61, 0x6d, // |com..h3.exam| 71
    0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,                         // |ple.com.|     83
];

// ; <<>> DOA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     DOA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     DOA    0 1 2 "text/plain" aHR0cHM6Ly9leGFtcGxlLmNvbS8=
// example.com.            300    IN     DOA    54321 5 1 "" AQID
#[rustfmt::skip]
const M66: [u8; 106] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. DOA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x01, 0x03, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=259, class=1, ttl=300, rdlen=40
    0xc0, 0x0c, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x28, // |.........,.(| 29
    // Answer 1 RDATA: 0 1 2 "text/plain" and the URI https://example.com/
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x0a, 0x74, 0x65, // |..........te| 41
    0x78, 0x74, 0x2f, 0x70, 0x6c, 0x61, 0x69, 0x6e, 0x68, 0x74, 0x74, 0x70, // |xt/plainhttp| 53
    0x73, 0x3a, 0x2f, 0x2f, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, // |s://example.| 65
    0x63, 0x6f, 0x6d, 0x2f,                                                 // |com/|         77
    // Answer 2 header: ptr->12, type=259, class=1, ttl=300, rdlen=13
    0xc0, 0x0c, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x0d, // |.........,..| 81
    // Answer 2 RDATA: 54321 5 1 "" and the object 010203
    0x00, 0x00, 0xd4, 0x31, 0x00, 0x00, 0x00, 0x05, 0x01, 0x00, 0x01, 0x02, // |...1........| 93
    0x03,                                                                   // |.|            105
];

// ; <<>> TA query for example.com.
// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 0
//
// ;; QUESTION SECTION:
// ;example.com.                  IN     TA
//
// ;; ANSWER SECTION:
// example.com.            300    IN     TA     12345 15 253 01020304
// example.com.            300    IN     TA     54321 13 253 0506070809
#[rustfmt::skip]
const M67: [u8; 70] = [
    // Header (id=0x1234, qdcount=1, ancount=2)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, // |.4..........| 0
    // Question: example.com. TA IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x80, 0x00, 0x00, 0x01,                                           // |.....|        24
    // Answer 1 header: ptr->12, type=32768, class=1, ttl=300, rdlen=8
    0xc0, 0x0c, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x08, // |.........,..| 29
    // Answer 1 RDATA: 12345 15 253 01020304
    0x30, 0x39, 0x0f, 0xfd, 0x01, 0x02, 0x03, 0x04,                         // |09......|     41
    // Answer 2 header: ptr->12, type=32768, class=1, ttl=300, rdlen=9
    0xc0, 0x0c, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x09, // |.........,..| 49
    // Answer 2 RDATA: 54321 13 253 0506070809
    0xd4, 0x31, 0x0d, 0xfd, 0x05, 0x06, 0x07, 0x08, 0x09,                   // |.1.......|    61
];

#[test]
fn test_whole_message() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReader");
    let header = mr.header().expect("failed to read the header");
    assert_eq!(header.id, 0x833);

    let question = mr.the_question_ref().expect("the_question_ref failed");
    assert_eq!(question.qtype, Type::A);
    assert_eq!(question.qclass, Class::IN);

    let mut headers = Vec::new();

    assert_eq!(mr.records_count(), 24);
    while mr.has_records() {
        let header = mr.record_header_ref().expect("record_header_ref failed");
        mr.skip_record_data(header.marker())
            .expect("skip_record_data failed");

        match header.section() {
            RecordsSection::Answer => assert!(question.qname.eq(header.name()).expect("eq failed")),
            RecordsSection::Additional => {
                assert!(question.qname.ne(header.name()).expect("ne failed"))
            }
            _ => {}
        }

        headers.push(header);
    }

    for h in headers {
        if h.section() != RecordsSection::Authority {
            continue;
        }

        assert_eq!(h.rtype(), Type::NS);
        assert_eq!(h.rclass(), Class::IN);
        assert_eq!(h.ttl(), 106241);

        let name: Name = h.name().try_into().expect("name_ref::try_into failed");
        assert_eq!(name.to_string(), "bbc.com.");

        mr.record_data_at::<Ns>(h.marker())
            .expect("record_data_at failed");
    }
}

#[test]
fn test_answer_section() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();
    let mut headers = Vec::new();

    loop {
        if !mr.has_records() {
            break;
        }

        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "bbc.com.");
        assert_eq!(header.rtype(), Type::A);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.section(), RecordsSection::Answer);
        assert_eq!(header.ttl(), 300);
        assert_eq!(header.rdlen(), 4);

        records.push(
            mr.record_data::<A>(header.marker())
                .expect("failed to read record data"),
        );
        headers.push(header);
    }

    assert_eq!(headers.len(), 4);
    assert_eq!(records.len(), 4);
    assert_eq!(
        records,
        vec![
            A {
                address: Ipv4Addr::from_str("151.101.128.81").unwrap()
            },
            A {
                address: Ipv4Addr::from_str("151.101.192.81").unwrap()
            },
            A {
                address: Ipv4Addr::from_str("151.101.64.81").unwrap()
            },
            A {
                address: Ipv4Addr::from_str("151.101.0.81").unwrap()
            },
        ]
    );

    for (h, d) in headers.iter().zip(records.iter()) {
        assert_eq!(
            *d,
            mr.record_data_at::<A>(h.marker())
                .expect("record_data_at failed")
        );
    }
}

#[test]
fn test_data_bytes() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Additional).expect("seek failed");

    let mut markers = Vec::new();
    let mut data = Vec::new();

    while mr.has_records() {
        let marker = mr.record_marker().expect("record_marker failed");
        if marker.rtype() == Type::AAAA {
            data.push(
                mr.record_data_bytes(&marker)
                    .expect("record_data_bytes failed"),
            );
            markers.push(marker);
        } else {
            mr.skip_record_data(&marker)
                .expect("skip_record_data failed");
        }
    }

    let addresses = [
        Ipv6Addr::from_str("2620:4d:4000:6259:7:9:0:1").unwrap(),
        Ipv6Addr::from_str("2a00:edc0:6259:7:9::2").unwrap(),
        Ipv6Addr::from_str("2607:f740:e04e::1").unwrap(),
        Ipv6Addr::from_str("2607:f740:e04e:4::1").unwrap(),
    ];
    assert_eq!(data.len(), addresses.len());

    for (d, a) in data.iter().zip(addresses.iter()) {
        assert_eq!(d, &a.octets());
    }

    for (d, m) in data.iter().zip(markers.iter()) {
        assert_eq!(
            &mr.record_data_bytes_at(m)
                .expect("record_data_bytes_at failed"),
            d
        );
    }
}

#[test]
fn test_seek() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.skip_questions().expect("skip_questions failed");

    // read the whole message to discover all section offsets
    while mr.has_records() {
        let marker = mr.record_marker().expect("marker failed");
        mr.skip_record_data(&marker)
            .expect("skip_record_data failed");
    }

    mr.seek(RecordsSection::Answer)
        .expect("seek(Answer) failed");
    assert_eq!(mr.records_count(), 24);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "bbc.com.");
    let a_record = mr.record_data::<A>(record_header.marker()).unwrap();
    assert_eq!(
        a_record.address,
        Ipv4Addr::from_str("151.101.128.81").unwrap()
    );

    mr.seek(RecordsSection::Authority)
        .expect("seek(Authority) failed");
    assert_eq!(mr.records_count(), 20);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "bbc.com.");
    let ns_record = mr.record_data::<Ns>(record_header.marker()).unwrap();
    assert_eq!(ns_record.nsdname.to_string(), "ddns1.bbc.com.");

    mr.seek(RecordsSection::Additional)
        .expect("seek(Additional) failed");
    assert_eq!(mr.records_count(), 12);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "dns0.bbc.co.uk.");
    let a_record = mr.record_data::<A>(record_header.marker()).unwrap();
    assert_eq!(a_record.address, Ipv4Addr::from_str("198.51.44.9").unwrap());
}

#[test]
fn test_answers_offset_is_known_after_skip_questions() {
    let mut mr = MessageReader::new(&M1[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.skip_questions().expect("skip_questions failed");
    mr.seek(RecordsSection::Answer).expect("seek failed");
    assert_eq!(mr.records_count(), 4);
}

#[test]
fn test_seek_empty_section() {
    let mut mr = MessageReader::new(&M1[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.skip_questions().expect("skip_questions failed");

    // read the whole message to discover all section offsets
    while mr.has_records() {
        let marker = mr.record_marker().expect("marker failed");
        mr.skip_record_data(&marker)
            .expect("skip_record_data failed");
    }

    mr.seek(RecordsSection::Answer).expect("seek failed");
    assert_eq!(mr.records_count(), 4);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "cnn.com.");
    assert_eq!(record_header.marker.section, RecordsSection::Answer);
    assert_eq!(record_header.marker.rtype, Type::A);
    assert_eq!(record_header.marker.rclass, Class::IN);
    assert_eq!(record_header.marker.ttl, 51);
    let a_record = mr.record_data::<A>(record_header.marker()).unwrap();
    assert_eq!(
        a_record.address,
        Ipv4Addr::from_str("151.101.129.67").unwrap()
    );

    mr.seek(RecordsSection::Authority)
        .expect("seek(Authority) failed");
    assert_eq!(mr.records_count(), 0);

    mr.seek(RecordsSection::Additional)
        .expect("seek(Additional) failed");
    assert_eq!(mr.records_count(), 0);
}

#[test]
fn test_seek_answer() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer)
        .expect("seek(Answer) failed");

    assert_eq!(mr.records_count(), 24);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "bbc.com.");
    let a_record = mr.record_data::<A>(record_header.marker()).unwrap();
    assert_eq!(
        a_record.address,
        Ipv4Addr::from_str("151.101.128.81").unwrap()
    );
}

#[test]
fn test_seek_authority() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Authority)
        .expect("seek(Authority) failed");

    assert_eq!(mr.records_count(), 20);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "bbc.com.");
    let ns_record = mr.record_data::<Ns>(record_header.marker()).unwrap();
    assert_eq!(ns_record.nsdname.to_string(), "ddns1.bbc.com.");
}

#[test]
fn test_srv_records() {
    let mut mr = MessageReader::new(&M2[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "_sip._tcp.example.com.");
        assert_eq!(header.rtype(), Type::SRV);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Srv>(header.marker())
                .expect("failed to read SRV record data"),
        );
    }

    assert_eq!(records.len(), 2);
    assert_eq!(
        records,
        vec![
            Srv {
                priority: 10,
                weight: 60,
                port: 5060,
                target: Name::from_str("sipserver.example.com.").unwrap(),
            },
            Srv {
                priority: 20,
                weight: 10,
                port: 5060,
                target: Name::from_str("backup.example.com.").unwrap(),
            },
        ]
    );
}

// Reads the three CAA answers of M3 with MessageReader, record header first and
// record data second, and checks the flags, tag and value of each.
#[test]
fn test_caa_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M3[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::CAA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Caa>(header.marker())
                .expect("failed to read CAA record data"),
        );
    }

    // the issuer critical flag is set on the iodef record only
    assert_eq!(records.len(), 3);
    assert_eq!(
        records,
        vec![
            Caa {
                flags: CaaFlags::default(),
                tag: b"issue".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            },
            Caa {
                flags: CaaFlags::ISSUER_CRITICAL,
                tag: b"iodef".to_vec(),
                value: b"mailto:security@example.com".to_vec(),
            },
            Caa {
                flags: CaaFlags::default(),
                tag: b"issuewild".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            },
        ]
    );
}

// Reads M3 through the records iterator of MessageIterator, which skips records
// of a type it does not support, and checks that it returns all three CAA
// answers as RecordData::Caa.
#[test]
fn test_caa_records_iterator() {
    let mi = MessageIterator::new(&M3[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the three records are the CAA answers for example.com.
    assert_eq!(records.len(), 3);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::CAA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    assert_eq!(
        rdata,
        vec![
            RecordData::Caa(Caa {
                flags: CaaFlags::default(),
                tag: b"issue".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            }),
            RecordData::Caa(Caa {
                flags: CaaFlags::ISSUER_CRITICAL,
                tag: b"iodef".to_vec(),
                value: b"mailto:security@example.com".to_vec(),
            }),
            RecordData::Caa(Caa {
                flags: CaaFlags::default(),
                tag: b"issuewild".to_vec(),
                value: b"letsencrypt.org".to_vec(),
            }),
        ]
    );
}

// Simulates a malformed first CAA answer by shrinking its rdata length to 1,
// which leaves room for the flags octet only, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_caa_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M3;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// Reads the two SPF answers of M4 with MessageReader, record header first and
// record data second, and checks the strings of each.
#[test]
fn test_spf_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M4[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        assert_eq!(header.section(), RecordsSection::Answer);
        assert_eq!(header.rtype(), Type::SPF);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        let spf = mr
            .record_data::<Spf>(header.marker())
            .expect("failed to read SPF record data");
        records.push((header.name().to_string(), spf));
    }

    // the second record keeps its two character-strings apart
    assert_eq!(
        records,
        vec![
            (
                "example.com.".to_string(),
                Spf {
                    strings: vec![b"v=spf1 -all".to_vec()],
                },
            ),
            (
                "mail.example.com.".to_string(),
                Spf {
                    strings: vec![
                        b"v=spf1 ip4:192.0.2.0/24 ".to_vec(),
                        b"include:_spf.example.com -all".to_vec(),
                    ],
                },
            ),
        ]
    );
}

// Reads M4 through the records iterator of MessageIterator, which skips records
// of a type it does not support, and checks that it returns both SPF answers
// as RecordData::Spf.
#[test]
fn test_spf_records_iterator() {
    let mi = MessageIterator::new(&M4[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // both records are SPF answers
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.rtype, Type::SPF);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    assert_eq!(
        rdata,
        vec![
            RecordData::Spf(Spf {
                strings: vec![b"v=spf1 -all".to_vec()],
            }),
            RecordData::Spf(Spf {
                strings: vec![
                    b"v=spf1 ip4:192.0.2.0/24 ".to_vec(),
                    b"include:_spf.example.com -all".to_vec(),
                ],
            }),
        ]
    );
}

// Simulates a malformed first SPF answer by shrinking its rdata length to 1,
// which leaves room for the length octet of its character-string only, and
// checks that the records iterator returns the error once and then stops.
#[test]
fn test_spf_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M4;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DS answers of M6, in message order.
fn m6_ds() -> Vec<Ds> {
    vec![
        Ds {
            key_tag: 2371,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            digest_type: DsDigestType::SHA256,
            digest: vec![
                0x9e, 0xb9, 0x6d, 0x8b, 0xa9, 0xc7, 0x23, 0xa2, 0x10, 0x5c, 0xf4, 0x91, 0x28, 0xe4,
                0x8e, 0x87, 0x60, 0xe7, 0xb7, 0xca, 0xf2, 0x8d, 0x01, 0x53, 0xf6, 0x46, 0x88, 0x36,
                0x32, 0xe8, 0xb4, 0xe1,
            ],
        },
        Ds {
            key_tag: 2371,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            digest_type: DsDigestType::SHA1,
            digest: vec![
                0x35, 0x1b, 0x06, 0xc7, 0x9e, 0xc2, 0x8a, 0x35, 0x41, 0x9e, 0x4c, 0x54, 0xb8, 0xb7,
                0xf4, 0xdb, 0xad, 0xb3, 0xc7, 0xbe,
            ],
        },
    ]
}

// Reads the two DS answers of M6 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_ds_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M6[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DS);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Ds>(header.marker())
                .expect("failed to read DS record data"),
        );
    }

    // the answers differ in the digest type and the digest
    assert_eq!(records, m6_ds());
}

// Reads M6 through the records iterator of MessageIterator and checks that it
// returns both DS answers as RecordData::Ds.
#[test]
fn test_ds_records_iterator() {
    let mi = MessageIterator::new(&M6[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the DS answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DS);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m6_ds().into_iter().map(RecordData::Ds).collect();
    assert_eq!(rdata, expected);
}

// Reads M6 as a RecordSet, which selects the answers by the type that Ds
// declares, and checks that it holds every DS answer.
#[test]
fn test_ds_record_set() {
    // read the DS answers of M6 into a RecordSet
    let rrset = RecordSet::<Ds>::from_msg(&M6[..]).expect("failed to read DS records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m6_ds());
}

// Simulates a malformed first DS answer by shrinking its rdata length to 4,
// which leaves no room for the digest, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_ds_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M6;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two SSHFP answers of M7, in message order.
fn m7_sshfp() -> Vec<Sshfp> {
    vec![
        Sshfp {
            algorithm: SshfpAlgorithm::ED25519,
            fingerprint_type: SshfpFingerprintType::SHA256,
            fingerprint: vec![
                0xfc, 0x3b, 0x91, 0x45, 0x4c, 0xbb, 0xd5, 0xa3, 0xbb, 0xa2, 0xff, 0xf2, 0x28, 0x06,
                0x4a, 0xd6, 0x3e, 0xa2, 0x5a, 0xa9, 0x0a, 0x73, 0xcf, 0x34, 0xba, 0x99, 0xc9, 0xe9,
                0xe6, 0xa2, 0xce, 0xf7,
            ],
        },
        Sshfp {
            algorithm: SshfpAlgorithm::RSA,
            fingerprint_type: SshfpFingerprintType::SHA1,
            fingerprint: vec![
                0x77, 0x4a, 0xfb, 0x00, 0x19, 0xd7, 0x69, 0x7e, 0x06, 0xb6, 0xf4, 0x36, 0x1b, 0xec,
                0xc9, 0x08, 0x78, 0x6d, 0x80, 0x33,
            ],
        },
    ]
}

// Reads the two SSHFP answers of M7 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_sshfp_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M7[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::SSHFP);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Sshfp>(header.marker())
                .expect("failed to read SSHFP record data"),
        );
    }

    // the answers differ in the algorithms and the fingerprint
    assert_eq!(records, m7_sshfp());
}

// Reads M7 through the records iterator of MessageIterator and checks that it
// returns both SSHFP answers as RecordData::Sshfp.
#[test]
fn test_sshfp_records_iterator() {
    let mi = MessageIterator::new(&M7[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the SSHFP answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::SSHFP);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m7_sshfp().into_iter().map(RecordData::Sshfp).collect();
    assert_eq!(rdata, expected);
}

// Reads M7 as a RecordSet, which selects the answers by the type that Sshfp
// declares, and checks that it holds every SSHFP answer.
#[test]
fn test_sshfp_record_set() {
    // read the SSHFP answers of M7 into a RecordSet
    let rrset = RecordSet::<Sshfp>::from_msg(&M7[..]).expect("failed to read SSHFP records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m7_sshfp());
}

// Simulates a malformed first SSHFP answer by shrinking its rdata length to 1,
// which leaves no room for the fingerprint type, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_sshfp_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M7;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two TLSA answers of M8, in message order.
fn m8_tlsa() -> Vec<Tlsa> {
    vec![
        Tlsa {
            certificate_usage: TlsaCertificateUsage::DANE_EE,
            selector: TlsaSelector::SPKI,
            matching_type: TlsaMatchingType::SHA2_256,
            association_data: vec![
                0x57, 0x59, 0x30, 0x5d, 0xd0, 0x11, 0x07, 0x2d, 0x94, 0x54, 0xb1, 0x63, 0x12, 0xec,
                0x7e, 0x34, 0x44, 0xb5, 0x27, 0x08, 0xe5, 0x99, 0xd5, 0x46, 0xc5, 0x09, 0xc9, 0xc4,
                0x1a, 0x16, 0x8b, 0xf2,
            ],
        },
        Tlsa {
            certificate_usage: TlsaCertificateUsage::DANE_TA,
            selector: TlsaSelector::CERT,
            matching_type: TlsaMatchingType::SHA2_512,
            association_data: vec![
                0x57, 0x73, 0x8c, 0xaf, 0x6f, 0x89, 0xf0, 0x87, 0x9b, 0x45, 0xec, 0x9e, 0x63, 0xe9,
                0xb2, 0x1b, 0xfd, 0x11, 0xfc, 0xe9, 0x34, 0xf5, 0x5a, 0xf7, 0x4c, 0x0c, 0x95, 0xe1,
                0x4f, 0xb8, 0x7c, 0x31, 0x17, 0x9b, 0x9b, 0xed, 0xae, 0xba, 0xdc, 0xf1, 0xbc, 0xa5,
                0x5f, 0x63, 0x0c, 0x77, 0xea, 0x10, 0x8b, 0x27, 0x5d, 0xc1, 0x5d, 0x7f, 0x04, 0xe0,
                0xa9, 0x57, 0x2e, 0xee, 0x7e, 0xef, 0x8b, 0x64,
            ],
        },
    ]
}

// Reads the two TLSA answers of M8 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_tlsa_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M8[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::TLSA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Tlsa>(header.marker())
                .expect("failed to read TLSA record data"),
        );
    }

    // the answers differ in every field
    assert_eq!(records, m8_tlsa());
}

// Reads M8 through the records iterator of MessageIterator and checks that it
// returns both TLSA answers as RecordData::Tlsa.
#[test]
fn test_tlsa_records_iterator() {
    let mi = MessageIterator::new(&M8[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the TLSA answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::TLSA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m8_tlsa().into_iter().map(RecordData::Tlsa).collect();
    assert_eq!(rdata, expected);
}

// Reads M8 as a RecordSet, which selects the answers by the type that Tlsa
// declares, and checks that it holds every TLSA answer.
#[test]
fn test_tlsa_record_set() {
    // read the TLSA answers of M8 into a RecordSet
    let rrset = RecordSet::<Tlsa>::from_msg(&M8[..]).expect("failed to read TLSA records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m8_tlsa());
}

// Simulates a malformed first TLSA answer by shrinking its rdata length to 3,
// which leaves no room for the association data, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_tlsa_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M8;
    msg[39..41].copy_from_slice(&[0x00, 0x03]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NAPTR answers of M9, in message order.
fn m9_naptr() -> Vec<Naptr> {
    vec![
        Naptr {
            order: 100,
            preference: 10,
            flags: b"u".to_vec(),
            services: b"E2U+sip".to_vec(),
            regexp: b"!^.*$!sip:info@example.com!".to_vec(),
            replacement: Name::root(),
        },
        Naptr {
            order: 100,
            preference: 20,
            flags: b"s".to_vec(),
            services: b"SIP+D2U".to_vec(),
            regexp: Vec::new(),
            replacement: Name::from_str("_sip._udp.example.com.").unwrap(),
        },
    ]
}

// Reads the two NAPTR answers of M9 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_naptr_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M9[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NAPTR);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Naptr>(header.marker())
                .expect("failed to read NAPTR record data"),
        );
    }

    // one answer uses the regexp and the other the replacement
    assert_eq!(records, m9_naptr());
}

// Reads M9 through the records iterator of MessageIterator and checks that it
// returns both NAPTR answers as RecordData::Naptr.
#[test]
fn test_naptr_records_iterator() {
    let mi = MessageIterator::new(&M9[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NAPTR answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NAPTR);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m9_naptr().into_iter().map(RecordData::Naptr).collect();
    assert_eq!(rdata, expected);
}

// Reads M9 as a RecordSet, which selects the answers by the type that Naptr
// declares, and checks that it holds every NAPTR answer.
#[test]
fn test_naptr_record_set() {
    // read the NAPTR answers of M9 into a RecordSet
    let rrset = RecordSet::<Naptr>::from_msg(&M9[..]).expect("failed to read NAPTR records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m9_naptr());
}

// Simulates a malformed first NAPTR answer by shrinking its rdata length to 4,
// which leaves no room for the flags, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_naptr_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M9;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two SVCB answers of M10, in message order.
fn m10_svcb() -> Vec<Svcb> {
    vec![
        Svcb {
            priority: 1,
            target: Name::from_str("svc.example.com.").unwrap(),
            params: vec![
                SvcParam::Alpn(vec![b"h2".to_vec(), b"h3".to_vec()]),
                SvcParam::Port(8443),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
            ],
        },
        Svcb {
            priority: 2,
            target: Name::root(),
            params: vec![
                SvcParam::Alpn(vec![b"h2".to_vec()]),
                SvcParam::Ipv6Hint(vec![Ipv6Addr::from_str("2001:db8::1").unwrap()]),
            ],
        },
    ]
}

// Reads the two SVCB answers of M10 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_svcb_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M10[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::SVCB);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Svcb>(header.marker())
                .expect("failed to read SVCB record data"),
        );
    }

    // one record names its endpoint, and the other uses the owner name
    assert_eq!(records, m10_svcb());
}

// Reads M10 through the records iterator of MessageIterator and checks that it
// returns both SVCB answers as RecordData::Svcb.
#[test]
fn test_svcb_records_iterator() {
    let mi = MessageIterator::new(&M10[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the SVCB answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::SVCB);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m10_svcb().into_iter().map(RecordData::Svcb).collect();
    assert_eq!(rdata, expected);
}

// Reads M10 as a RecordSet, which selects the answers by the type that Svcb
// declares, and checks that it holds every SVCB answer.
#[test]
fn test_svcb_record_set() {
    // read the SVCB answers of M10 into a RecordSet
    let rrset = RecordSet::<Svcb>::from_msg(&M10[..]).expect("failed to read SVCB records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m10_svcb());
}

// Simulates a malformed first SVCB answer by shrinking its rdata length to 4,
// which cuts its target short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_svcb_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M10;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// Simulates a first SVCB answer whose parameters are out of order by changing
// the key of its port to alpn, the key before it, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_svcb_records_iterator_bad_params() {
    // the key of the port of the first answer is the big-endian u16 at offset
    // 70
    let mut msg = M10;
    msg[70..72].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::BAD_RECORD_DATA));
    assert!(records.next().is_none());
}

// The two HTTPS answers of M11, in message order.
fn m11_https() -> Vec<Https> {
    vec![
        Https {
            priority: 1,
            target: Name::root(),
            params: vec![
                SvcParam::Alpn(vec![b"h3".to_vec(), b"h2".to_vec()]),
                SvcParam::Ipv4Hint(vec![Ipv4Addr::new(192, 0, 2, 1)]),
            ],
        },
        Https {
            priority: 2,
            target: Name::from_str("svc.example.com.").unwrap(),
            params: vec![
                SvcParam::Alpn(vec![b"h2".to_vec()]),
                SvcParam::NoDefaultAlpn,
                SvcParam::Port(8443),
            ],
        },
    ]
}

// Reads the two HTTPS answers of M11 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_https_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M11[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::HTTPS);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Https>(header.marker())
                .expect("failed to read HTTPS record data"),
        );
    }

    // one record uses the owner name, and the other names its endpoint
    assert_eq!(records, m11_https());
}

// Reads M11 through the records iterator of MessageIterator and checks that it
// returns both HTTPS answers as RecordData::Https.
#[test]
fn test_https_records_iterator() {
    let mi = MessageIterator::new(&M11[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the HTTPS answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::HTTPS);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m11_https().into_iter().map(RecordData::Https).collect();
    assert_eq!(rdata, expected);
}

// Reads M11 as a RecordSet, which selects the answers by the type that Https
// declares, and checks that it holds every HTTPS answer.
#[test]
fn test_https_record_set() {
    // read the HTTPS answers of M11 into a RecordSet
    let rrset = RecordSet::<Https>::from_msg(&M11[..]).expect("failed to read HTTPS records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m11_https());
}

// Simulates a malformed first HTTPS answer by shrinking its rdata length to 2,
// which leaves no room for its target, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_https_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M11;
    msg[39..41].copy_from_slice(&[0x00, 0x02]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DNSKEY answers of M12, in message order.
fn m12_dnskey() -> Vec<Dnskey> {
    vec![
        Dnskey {
            flags: DnskeyFlags::from(257),
            protocol: 3,
            algorithm: DnssecAlgorithm::ED25519,
            public_key: vec![
                0xea, 0x80, 0x86, 0x52, 0x32, 0xb5, 0x03, 0x5b, 0x60, 0xa3, 0x01, 0x93, 0xd2, 0x78,
                0x2f, 0xf2, 0x10, 0xac, 0x00, 0x19, 0x3e, 0x7f, 0x60, 0x27, 0x1a, 0xbc, 0xa7, 0x47,
                0xdb, 0x21, 0xc3, 0xef,
            ],
        },
        Dnskey {
            flags: DnskeyFlags::ZONE_KEY,
            protocol: 3,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            public_key: vec![
                0xea, 0x18, 0xaf, 0x11, 0xef, 0xb6, 0xea, 0xb9, 0xdf, 0x46, 0x01, 0x89, 0x4a, 0x83,
                0x71, 0xba, 0x16, 0xac, 0xa8, 0x3f, 0x64, 0x7b, 0x02, 0xb5, 0xd1, 0xde, 0x92, 0xa9,
                0x25, 0x9d, 0x4a, 0x3b, 0xf7, 0x7b, 0xe0, 0x57, 0x95, 0x09, 0xb1, 0x56, 0xcd, 0x58,
                0x20, 0xc6, 0xad, 0x7c, 0x63, 0x6b, 0x34, 0x45, 0xc3, 0xfe, 0xc9, 0xb5, 0xc9, 0x18,
                0x46, 0x74, 0xee, 0x2e, 0x89, 0x03, 0x8e, 0xea,
            ],
        },
    ]
}

// Reads the two DNSKEY answers of M12 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_dnskey_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M12[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DNSKEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Dnskey>(header.marker())
                .expect("failed to read DNSKEY record data"),
        );
    }

    // the answers are a key signing key and a zone signing key
    assert_eq!(records, m12_dnskey());
    assert!(records[0].flags.zone_key() && records[0].flags.secure_entry_point());
    assert!(records[1].flags.zone_key() && !records[1].flags.secure_entry_point());
}

// Reads M12 through the records iterator of MessageIterator and checks that it
// returns both DNSKEY answers as RecordData::Dnskey.
#[test]
fn test_dnskey_records_iterator() {
    let mi = MessageIterator::new(&M12[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the DNSKEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DNSKEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m12_dnskey().into_iter().map(RecordData::Dnskey).collect();
    assert_eq!(rdata, expected);
}

// Reads M12 as a RecordSet, which selects the answers by the type that Dnskey
// declares, and checks that it holds every DNSKEY answer.
#[test]
fn test_dnskey_record_set() {
    // read the DNSKEY answers of M12 into a RecordSet
    let rrset = RecordSet::<Dnskey>::from_msg(&M12[..]).expect("failed to read DNSKEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m12_dnskey());
}

// Simulates a malformed first DNSKEY answer by shrinking its rdata length to
// 4, which leaves no room for the public key, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_dnskey_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M12;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two RRSIG answers of M13, in message order.
fn m13_rrsig() -> Vec<Rrsig> {
    let rrsig = |type_covered, original_ttl, signature| Rrsig {
        type_covered,
        algorithm: DnssecAlgorithm::ECDSAP256SHA256,
        labels: 2,
        original_ttl,
        signature_expiration: 1800921600,
        signature_inception: 1798329600,
        key_tag: 2371,
        signer_name: Name::from_str("example.com.").unwrap(),
        signature,
    };
    vec![
        rrsig(
            Type::A,
            300,
            vec![
                0x41, 0x92, 0xd0, 0xd9, 0x29, 0x0f, 0x60, 0x26, 0x98, 0x03, 0x39, 0xb7, 0xf1, 0x74,
                0x78, 0xf2, 0x8e, 0x30, 0x9d, 0x4f, 0x7c, 0xd8, 0x15, 0xf6, 0xc7, 0x87, 0xe5, 0x38,
                0x39, 0x63, 0xa8, 0x35, 0x5f, 0x83, 0xac, 0x57, 0x79, 0x5d, 0xd1, 0xf7, 0x7d, 0x9e,
                0x7d, 0x26, 0x05, 0x2f, 0x89, 0xff, 0x05, 0xc6, 0xbc, 0x57, 0x04, 0xd1, 0x90, 0xef,
                0xaa, 0xf0, 0xc0, 0xf7, 0xb3, 0x2e, 0xa2, 0xfa,
            ],
        ),
        rrsig(
            Type::DNSKEY,
            3600,
            vec![
                0x99, 0x97, 0xe3, 0x15, 0xbf, 0x0f, 0xc0, 0xa5, 0xa2, 0xb6, 0x25, 0xfa, 0xe2, 0x0d,
                0xbd, 0x48, 0x5f, 0xce, 0x3e, 0x86, 0xef, 0x36, 0x57, 0xb2, 0xec, 0x25, 0x6d, 0xad,
                0xd3, 0xfb, 0x54, 0x3a, 0x6d, 0xf1, 0xab, 0x6c, 0x36, 0x1a, 0x9b, 0x69, 0x2e, 0xcf,
                0xe8, 0x25, 0x9a, 0xf5, 0x67, 0xbd, 0x2d, 0x4d, 0x7a, 0x1f, 0x78, 0xb9, 0xa6, 0xa0,
                0xaf, 0xbe, 0x7c, 0x32, 0x08, 0x8a, 0x11, 0xfc,
            ],
        ),
    ]
}

// Reads the two RRSIG answers of M13 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_rrsig_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M13[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::RRSIG);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Rrsig>(header.marker())
                .expect("failed to read RRSIG record data"),
        );
    }

    // the answers sign the A and the DNSKEY records of the zone
    assert_eq!(records, m13_rrsig());
}

// Reads M13 through the records iterator of MessageIterator and checks that it
// returns both RRSIG answers as RecordData::Rrsig.
#[test]
fn test_rrsig_records_iterator() {
    let mi = MessageIterator::new(&M13[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the RRSIG answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::RRSIG);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m13_rrsig().into_iter().map(RecordData::Rrsig).collect();
    assert_eq!(rdata, expected);
}

// Reads M13 as a RecordSet, which selects the answers by the type that Rrsig
// declares, and checks that it holds every RRSIG answer.
#[test]
fn test_rrsig_record_set() {
    // read the RRSIG answers of M13 into a RecordSet
    let rrset = RecordSet::<Rrsig>::from_msg(&M13[..]).expect("failed to read RRSIG records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m13_rrsig());
}

// Simulates a malformed first RRSIG answer by shrinking its rdata length to
// 31, which ends the rdata with the signer's name and leaves no room for the
// signature, and checks that the records iterator returns the error once and
// then stops.
#[test]
fn test_rrsig_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M13;
    msg[39..41].copy_from_slice(&[0x00, 0x1f]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NSEC answers of M14, in message order.
fn m14_nsec() -> Vec<Nsec> {
    vec![
        Nsec {
            next_domain_name: Name::from_str("www.example.com.").unwrap(),
            types: vec![
                Type::A,
                Type::NS,
                Type::SOA,
                Type::MX,
                Type::TXT,
                Type::AAAA,
                Type::RRSIG,
                Type::NSEC,
                Type::DNSKEY,
                Type::CAA,
            ],
        },
        Nsec {
            next_domain_name: Name::from_str("\\000.example.com.").unwrap(),
            types: vec![Type::RRSIG, Type::NSEC, Type::NXNAME],
        },
    ]
}

// Reads the two NSEC answers of M14 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_nsec_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M14[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NSEC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nsec>(header.marker())
                .expect("failed to read NSEC record data"),
        );
    }

    // the first answer lists types of two windows, the second the NXNAME
    // meta type of compact denial of existence
    assert_eq!(records, m14_nsec());
}

// Reads M14 through the records iterator of MessageIterator and checks that it
// returns both NSEC answers as RecordData::Nsec.
#[test]
fn test_nsec_records_iterator() {
    let mi = MessageIterator::new(&M14[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NSEC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NSEC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m14_nsec().into_iter().map(RecordData::Nsec).collect();
    assert_eq!(rdata, expected);
}

// Reads M14 as a RecordSet, which selects the answers by the type that Nsec
// declares, and checks that it holds every NSEC answer.
#[test]
fn test_nsec_record_set() {
    // read the NSEC answers of M14 into a RecordSet
    let rrset = RecordSet::<Nsec>::from_msg(&M14[..]).expect("failed to read NSEC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m14_nsec());
}

// Simulates a malformed first NSEC answer by shrinking its rdata length to 28,
// which leaves out the one octet of the bitmap of window 1, and checks that
// the records iterator returns the error once and then stops.
#[test]
fn test_nsec_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M14;
    msg[39..41].copy_from_slice(&[0x00, 0x1c]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NSEC3 answers of M15, in message order.
fn m15_nsec3() -> Vec<Nsec3> {
    vec![
        Nsec3 {
            hash_algorithm: Nsec3HashAlgorithm::SHA1,
            flags: Nsec3Flags::OPT_OUT,
            iterations: 0,
            salt: vec![],
            next_hashed_owner_name: vec![
                0x65, 0x6f, 0x04, 0x87, 0xf1, 0x75, 0xf6, 0x5c, 0x8b, 0xba, 0x24, 0x14, 0x34, 0xe0,
                0x8b, 0x2f, 0x84, 0x06, 0x23, 0x0d,
            ],
            types: vec![
                Type::A,
                Type::NS,
                Type::SOA,
                Type::MX,
                Type::RRSIG,
                Type::DNSKEY,
            ],
        },
        Nsec3 {
            hash_algorithm: Nsec3HashAlgorithm::SHA1,
            flags: Nsec3Flags::default(),
            iterations: 10,
            salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
            next_hashed_owner_name: vec![
                0xe2, 0x55, 0xa6, 0xef, 0x72, 0xe1, 0x28, 0xec, 0xef, 0x87, 0xac, 0x59, 0xac, 0x30,
                0x4b, 0xe3, 0x48, 0xee, 0x0f, 0x96,
            ],
            types: vec![],
        },
    ]
}

// Reads the two NSEC3 answers of M15 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_nsec3_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M15[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NSEC3);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nsec3>(header.marker())
                .expect("failed to read NSEC3 record data"),
        );
    }

    // the first answer opts out and has no salt, the second has a salt and
    // no types, as at an empty non-terminal
    assert_eq!(records, m15_nsec3());
    assert!(records[0].flags.opt_out());
    assert!(!records[1].flags.opt_out());
}

// Reads M15 through the records iterator of MessageIterator and checks that it
// returns both NSEC3 answers as RecordData::Nsec3.
#[test]
fn test_nsec3_records_iterator() {
    let mi = MessageIterator::new(&M15[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NSEC3 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NSEC3);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m15_nsec3().into_iter().map(RecordData::Nsec3).collect();
    assert_eq!(rdata, expected);
}

// Reads M15 as a RecordSet, which selects the answers by the type that Nsec3
// declares, and checks that it holds every NSEC3 answer.
#[test]
fn test_nsec3_record_set() {
    // read the NSEC3 answers of M15 into a RecordSet
    let rrset = RecordSet::<Nsec3>::from_msg(&M15[..]).expect("failed to read NSEC3 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m15_nsec3());
}

// Simulates a malformed first NSEC3 answer by shrinking its rdata length to
// 20, which ends the rdata inside the next hashed owner name, and checks that
// the records iterator returns the error once and then stops.
#[test]
fn test_nsec3_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M15;
    msg[39..41].copy_from_slice(&[0x00, 0x14]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NSEC3PARAM answers of M16, in message order.
fn m16_nsec3param() -> Vec<Nsec3param> {
    vec![
        Nsec3param {
            hash_algorithm: Nsec3HashAlgorithm::SHA1,
            flags: Nsec3paramFlags::default(),
            iterations: 0,
            salt: vec![],
        },
        Nsec3param {
            hash_algorithm: Nsec3HashAlgorithm::SHA1,
            flags: Nsec3paramFlags::default(),
            iterations: 10,
            salt: vec![0xaa, 0xbb, 0xcc, 0xdd],
        },
    ]
}

// Reads the two NSEC3PARAM answers of M16 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_nsec3param_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M16[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NSEC3PARAM);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nsec3param>(header.marker())
                .expect("failed to read NSEC3PARAM record data"),
        );
    }

    // the first answer has no salt, the second one has
    assert_eq!(records, m16_nsec3param());
}

// Reads M16 through the records iterator of MessageIterator and checks that it
// returns both NSEC3PARAM answers as RecordData::Nsec3param.
#[test]
fn test_nsec3param_records_iterator() {
    let mi = MessageIterator::new(&M16[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NSEC3PARAM answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NSEC3PARAM);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m16_nsec3param()
        .into_iter()
        .map(RecordData::Nsec3param)
        .collect();
    assert_eq!(rdata, expected);
}

// Reads M16 as a RecordSet, which selects the answers by the type that
// Nsec3param declares, and checks that it holds every NSEC3PARAM answer.
#[test]
fn test_nsec3param_record_set() {
    // read the NSEC3PARAM answers of M16 into a RecordSet
    let rrset =
        RecordSet::<Nsec3param>::from_msg(&M16[..]).expect("failed to read NSEC3PARAM records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m16_nsec3param());
}

// Simulates a malformed first NSEC3PARAM answer by shrinking its rdata length
// to 4, which leaves no room for the salt length, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_nsec3param_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M16;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two CDS answers of M17, in message order.
fn m17_cds() -> Vec<Cds> {
    vec![
        Cds {
            key_tag: 2371,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            digest_type: DsDigestType::SHA256,
            digest: vec![
                0x5c, 0xe2, 0x94, 0x79, 0x1c, 0x87, 0x0a, 0xa3, 0x89, 0xa0, 0x47, 0xfe, 0xfa, 0x16,
                0x1b, 0xff, 0xab, 0xa4, 0xaf, 0x08, 0x18, 0xe6, 0x72, 0x64, 0xe9, 0x31, 0x3f, 0x70,
                0x9b, 0x4d, 0x38, 0x8d,
            ],
        },
        Cds {
            key_tag: 0,
            algorithm: DnssecAlgorithm::DELETE,
            digest_type: DsDigestType::from(0),
            digest: vec![0x00],
        },
    ]
}

// Reads the two CDS answers of M17 with MessageReader, record header first and
// record data second, and checks the fields of each.
#[test]
fn test_cds_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M17[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::CDS);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Cds>(header.marker())
                .expect("failed to read CDS record data"),
        );
    }

    // the first answer refers to a key, the second is the delete form
    assert_eq!(records, m17_cds());
}

// Reads M17 through the records iterator of MessageIterator and checks that it
// returns both CDS answers as RecordData::Cds.
#[test]
fn test_cds_records_iterator() {
    let mi = MessageIterator::new(&M17[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the CDS answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::CDS);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m17_cds().into_iter().map(RecordData::Cds).collect();
    assert_eq!(rdata, expected);
}

// Reads M17 as a RecordSet, which selects the answers by the type that Cds
// declares, and checks that it holds every CDS answer.
#[test]
fn test_cds_record_set() {
    // read the CDS answers of M17 into a RecordSet
    let rrset = RecordSet::<Cds>::from_msg(&M17[..]).expect("failed to read CDS records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m17_cds());
}

// Simulates a malformed first CDS answer by shrinking its rdata length to 4,
// which leaves no room for the digest, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_cds_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M17;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two CDNSKEY answers of M18, in message order.
fn m18_cdnskey() -> Vec<Cdnskey> {
    vec![
        Cdnskey {
            flags: DnskeyFlags::from(257),
            protocol: 3,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            public_key: vec![
                0x2b, 0xc3, 0x76, 0xd9, 0xd0, 0x9d, 0x78, 0xdb, 0x93, 0x87, 0xa4, 0x65, 0xeb, 0x34,
                0xca, 0x6b, 0x80, 0xdb, 0xe4, 0x18, 0x7d, 0xe8, 0x28, 0xc1, 0x37, 0x07, 0x99, 0xc5,
                0x52, 0x6f, 0x8c, 0x54, 0x59, 0x34, 0xa8, 0xed, 0x14, 0xef, 0xbd, 0x09, 0x81, 0x29,
                0x3f, 0x0d, 0x7b, 0xeb, 0xb1, 0x98, 0x97, 0x24, 0x84, 0xa2, 0xa9, 0x58, 0x58, 0xbe,
                0x35, 0x48, 0x83, 0x6e, 0xdb, 0xa2, 0x12, 0x63,
            ],
        },
        Cdnskey {
            flags: DnskeyFlags::default(),
            protocol: 3,
            algorithm: DnssecAlgorithm::DELETE,
            public_key: vec![0x00],
        },
    ]
}

// Reads the two CDNSKEY answers of M18 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_cdnskey_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M18[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::CDNSKEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Cdnskey>(header.marker())
                .expect("failed to read CDNSKEY record data"),
        );
    }

    // the first answer is a key signing key, the second is the delete form
    assert_eq!(records, m18_cdnskey());
    assert!(records[0].flags.secure_entry_point());
}

// Reads M18 through the records iterator of MessageIterator and checks that it
// returns both CDNSKEY answers as RecordData::Cdnskey.
#[test]
fn test_cdnskey_records_iterator() {
    let mi = MessageIterator::new(&M18[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the CDNSKEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::CDNSKEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m18_cdnskey().into_iter().map(RecordData::Cdnskey).collect();
    assert_eq!(rdata, expected);
}

// Reads M18 as a RecordSet, which selects the answers by the type that Cdnskey
// declares, and checks that it holds every CDNSKEY answer.
#[test]
fn test_cdnskey_record_set() {
    // read the CDNSKEY answers of M18 into a RecordSet
    let rrset = RecordSet::<Cdnskey>::from_msg(&M18[..]).expect("failed to read CDNSKEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m18_cdnskey());
}

// Simulates a malformed first CDNSKEY answer by shrinking its rdata length to
// 4, which leaves no room for the public key, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_cdnskey_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M18;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two RP answers of M19, in message order.
fn m19_rp() -> Vec<Rp> {
    vec![
        Rp {
            mbox_dname: Name::from_str("hostmaster.example.com.").unwrap(),
            txt_dname: Name::from_str("info.example.com.").unwrap(),
        },
        Rp {
            mbox_dname: Name::root(),
            txt_dname: Name::root(),
        },
    ]
}

// Reads the two RP answers of M19 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_rp_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M19[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::RP);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Rp>(header.marker())
                .expect("failed to read RP record data"),
        );
    }

    // the first answer names a mailbox and a TXT name, the second neither
    assert_eq!(records, m19_rp());
}

// Reads M19 through the records iterator of MessageIterator and checks that it
// returns both RP answers as RecordData::Rp.
#[test]
fn test_rp_records_iterator() {
    let mi = MessageIterator::new(&M19[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the RP answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::RP);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m19_rp().into_iter().map(RecordData::Rp).collect();
    assert_eq!(rdata, expected);
}

// Reads M19 as a RecordSet, which selects the answers by the type that Rp
// declares, and checks that it holds every RP answer.
#[test]
fn test_rp_record_set() {
    // read the RP answers of M19 into a RecordSet
    let rrset = RecordSet::<Rp>::from_msg(&M19[..]).expect("failed to read RP records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m19_rp());
}

// Simulates a malformed first RP answer by shrinking its rdata length to 13,
// which leaves no room for the TXT name, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_rp_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M19;
    msg[39..41].copy_from_slice(&[0x00, 0x0d]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two LOC answers of M20, in message order.
fn m20_loc() -> Vec<Loc> {
    vec![
        Loc {
            size: 0x33,
            horizontal_precision: 0x16,
            vertical_precision: 0x13,
            latitude: 0x8917_2dd0,
            longitude: 0x70be_15f0,
            altitude: 0x0098_8d20,
        },
        Loc {
            size: 0,
            horizontal_precision: 0,
            vertical_precision: 0,
            latitude: (1 << 31) - 90 * 3_600_000,
            longitude: (1 << 31) - 180 * 3_600_000,
            altitude: 0,
        },
    ]
}

// Reads the two LOC answers of M20 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_loc_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M20[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::LOC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Loc>(header.marker())
                .expect("failed to read LOC record data"),
        );
    }

    // the first answer is the example of RFC 1876, the second the lowest corner
    assert_eq!(records, m20_loc());
}

// Reads M20 through the records iterator of MessageIterator and checks that it
// returns both LOC answers as RecordData::Loc.
#[test]
fn test_loc_records_iterator() {
    let mi = MessageIterator::new(&M20[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the LOC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::LOC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m20_loc().into_iter().map(RecordData::Loc).collect();
    assert_eq!(rdata, expected);
}

// Reads M20 as a RecordSet, which selects the answers by the type that Loc
// declares, and checks that it holds every LOC answer.
#[test]
fn test_loc_record_set() {
    // read the LOC answers of M20 into a RecordSet
    let rrset = RecordSet::<Loc>::from_msg(&M20[..]).expect("failed to read LOC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m20_loc());
}

// Simulates a malformed first LOC answer by shrinking its rdata length to 15,
// which leaves no room for the last octet of the altitude, and checks that the
// records iterator returns the error once and then stops.
#[test]
fn test_loc_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M20;
    msg[39..41].copy_from_slice(&[0x00, 0x0f]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two CERT answers of M21, in message order.
fn m21_cert() -> Vec<Cert> {
    vec![
        Cert {
            cert_type: CertType::PGP,
            key_tag: 0,
            algorithm: DnssecAlgorithm::from(0),
            certificate: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        },
        Cert {
            cert_type: CertType::IPKIX,
            key_tag: 12345,
            algorithm: DnssecAlgorithm::RSASHA256,
            certificate: b"https://example.com/cert".to_vec(),
        },
    ]
}

// Reads the two CERT answers of M21 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_cert_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M21[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::CERT);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Cert>(header.marker())
                .expect("failed to read CERT record data"),
        );
    }

    // the first answer holds an OpenPGP packet, the second the URL of a certificate
    assert_eq!(records, m21_cert());
}

// Reads M21 through the records iterator of MessageIterator and checks that it
// returns both CERT answers as RecordData::Cert.
#[test]
fn test_cert_records_iterator() {
    let mi = MessageIterator::new(&M21[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the CERT answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::CERT);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m21_cert().into_iter().map(RecordData::Cert).collect();
    assert_eq!(rdata, expected);
}

// Reads M21 as a RecordSet, which selects the answers by the type that Cert
// declares, and checks that it holds every CERT answer.
#[test]
fn test_cert_record_set() {
    // read the CERT answers of M21 into a RecordSet
    let rrset = RecordSet::<Cert>::from_msg(&M21[..]).expect("failed to read CERT records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m21_cert());
}

// Simulates a malformed first CERT answer by shrinking its rdata length to 5,
// which leaves no room for the certificate, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_cert_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M21;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DNAME answers of M22, in message order. RFC 6672 section 2.4 allows
// a name a single DNAME record, so the pair stands for a server that breaks
// the rule, which the reader does not check.
fn m22_dname() -> Vec<Dname> {
    vec![
        Dname {
            target: Name::from_str("example.net.").unwrap(),
        },
        Dname {
            target: Name::from_str("sub.example.com.").unwrap(),
        },
    ]
}

// Reads the two DNAME answers of M22 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_dname_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M22[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DNAME);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Dname>(header.marker())
                .expect("failed to read DNAME record data"),
        );
    }

    // the first target is written in full, the second compressed
    assert_eq!(records, m22_dname());
}

// Reads M22 through the records iterator of MessageIterator and checks that it
// returns both DNAME answers as RecordData::Dname.
#[test]
fn test_dname_records_iterator() {
    let mi = MessageIterator::new(&M22[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the DNAME answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DNAME);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m22_dname().into_iter().map(RecordData::Dname).collect();
    assert_eq!(rdata, expected);
}

// Reads M22 as a RecordSet, which selects the answers by the type that Dname
// declares, and checks that it holds every DNAME answer.
#[test]
fn test_dname_record_set() {
    // read the DNAME answers of M22 into a RecordSet
    let rrset = RecordSet::<Dname>::from_msg(&M22[..]).expect("failed to read DNAME records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m22_dname());
}

// Simulates a malformed first DNAME answer by shrinking its rdata length to
// 12, which cuts the root label off its target, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_dname_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M22;
    msg[39..41].copy_from_slice(&[0x00, 0x0c]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two IPSECKEY answers of M23, in message order.
fn m23_ipseckey() -> Vec<Ipseckey> {
    vec![
        Ipseckey {
            precedence: 10,
            gateway: IpseckeyGateway::Ipv4(Ipv4Addr::new(192, 0, 2, 38)),
            algorithm: IpseckeyAlgorithm::RSA,
            public_key: vec![
                0x01, 0x03, 0x51, 0x53, 0x79, 0x86, 0xed, 0x35, 0x53, 0x3b, 0x60, 0x64, 0x47, 0x8e,
                0xee, 0xb2, 0x7b, 0x5b, 0xd7, 0x4d, 0xae, 0x14, 0x9b, 0x6e, 0x81, 0xba, 0x3a, 0x05,
                0x21, 0xaf, 0x82, 0xab, 0x78, 0x01,
            ],
        },
        Ipseckey {
            precedence: 10,
            gateway: IpseckeyGateway::Name(Name::from_str("mygateway.example.com.").unwrap()),
            algorithm: IpseckeyAlgorithm::NO_KEY,
            public_key: vec![],
        },
    ]
}

// Reads the two IPSECKEY answers of M23 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_ipseckey_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M23[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::IPSECKEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Ipseckey>(header.marker())
                .expect("failed to read IPSECKEY record data"),
        );
    }

    // the first answer names an IPv4 gateway and a key, the second a gateway by name and no key
    assert_eq!(records, m23_ipseckey());
}

// Reads M23 through the records iterator of MessageIterator and checks that it
// returns both IPSECKEY answers as RecordData::Ipseckey.
#[test]
fn test_ipseckey_records_iterator() {
    let mi = MessageIterator::new(&M23[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the IPSECKEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::IPSECKEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m23_ipseckey()
        .into_iter()
        .map(RecordData::Ipseckey)
        .collect();
    assert_eq!(rdata, expected);
}

// Reads M23 as a RecordSet, which selects the answers by the type that Ipseckey
// declares, and checks that it holds every IPSECKEY answer.
#[test]
fn test_ipseckey_record_set() {
    // read the IPSECKEY answers of M23 into a RecordSet
    let rrset = RecordSet::<Ipseckey>::from_msg(&M23[..]).expect("failed to read IPSECKEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m23_ipseckey());
}

// Simulates a malformed first IPSECKEY answer by shrinking its rdata length to
// 6, which cuts the last octet off its IPv4 gateway, and checks that the
// records iterator returns the error once and then stops.
#[test]
fn test_ipseckey_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M23;
    msg[39..41].copy_from_slice(&[0x00, 0x06]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DHCID answers of M24, in message order.
fn m24_dhcid() -> Vec<Dhcid> {
    vec![
        Dhcid {
            data: vec![
                0x00, 0x02, 0x01, 0x63, 0x6f, 0xc0, 0xb8, 0x27, 0x1c, 0x82, 0x82, 0x5b, 0xb1, 0xac,
                0x5c, 0x41, 0xcf, 0x53, 0x51, 0xaa, 0x69, 0xb4, 0xfe, 0xbd, 0x94, 0xe8, 0xf1, 0x7c,
                0xdb, 0x95, 0x00, 0x0d, 0xa4, 0x8c, 0x40,
            ],
        },
        Dhcid {
            data: vec![
                0x00, 0x01, 0x01, 0x39, 0x20, 0xfe, 0x5d, 0x1d, 0xce, 0xb3, 0xfd, 0x0b, 0xa3, 0x37,
                0x97, 0x56, 0xa7, 0x0d, 0x73, 0xb1, 0x70, 0x09, 0xf4, 0x1d, 0x58, 0xbd, 0xdb, 0xfc,
                0xd6, 0xa2, 0x50, 0x39, 0x56, 0xd8, 0xda,
            ],
        },
    ]
}

// Reads the two DHCID answers of M24 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_dhcid_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M24[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DHCID);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Dhcid>(header.marker())
                .expect("failed to read DHCID record data"),
        );
    }

    // the answers are the first two examples of RFC 4701 section 3.6
    assert_eq!(records, m24_dhcid());
}

// Reads M24 through the records iterator of MessageIterator and checks that it
// returns both DHCID answers as RecordData::Dhcid.
#[test]
fn test_dhcid_records_iterator() {
    let mi = MessageIterator::new(&M24[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the DHCID answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DHCID);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m24_dhcid().into_iter().map(RecordData::Dhcid).collect();
    assert_eq!(rdata, expected);
}

// Reads M24 as a RecordSet, which selects the answers by the type that Dhcid
// declares, and checks that it holds every DHCID answer.
#[test]
fn test_dhcid_record_set() {
    // read the DHCID answers of M24 into a RecordSet
    let rrset = RecordSet::<Dhcid>::from_msg(&M24[..]).expect("failed to read DHCID records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m24_dhcid());
}

// Simulates a malformed first DHCID answer by shrinking its rdata length to
// 0, which leaves no data, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_dhcid_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M24;
    msg[39..41].copy_from_slice(&[0x00, 0x00]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two SMIMEA answers of M25, in message order.
fn m25_smimea() -> Vec<Smimea> {
    vec![
        Smimea {
            certificate_usage: TlsaCertificateUsage::DANE_EE,
            selector: TlsaSelector::SPKI,
            matching_type: TlsaMatchingType::SHA2_256,
            association_data: vec![
                0xd8, 0x53, 0xde, 0x8a, 0xbd, 0xdb, 0xb5, 0xeb, 0x1f, 0xd4, 0xbe, 0x5a, 0x30, 0x91,
                0xd0, 0xa4, 0x48, 0x43, 0x19, 0xb0, 0x1c, 0x74, 0x08, 0xf5, 0x4e, 0x24, 0xc5, 0x13,
                0x3d, 0x76, 0xa7, 0x27,
            ],
        },
        Smimea {
            certificate_usage: TlsaCertificateUsage::DANE_EE,
            selector: TlsaSelector::CERT,
            matching_type: TlsaMatchingType::FULL,
            association_data: vec![0x30, 0x82, 0x01, 0x0a],
        },
    ]
}

// Reads the two SMIMEA answers of M25 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_smimea_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M25[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::SMIMEA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Smimea>(header.marker())
                .expect("failed to read SMIMEA record data"),
        );
    }

    // the first answer holds a digest, the second a certificate
    assert_eq!(records, m25_smimea());
}

// Reads M25 through the records iterator of MessageIterator and checks that it
// returns both SMIMEA answers as RecordData::Smimea.
#[test]
fn test_smimea_records_iterator() {
    let mi = MessageIterator::new(&M25[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the SMIMEA answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::SMIMEA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m25_smimea().into_iter().map(RecordData::Smimea).collect();
    assert_eq!(rdata, expected);
}

// Reads M25 as a RecordSet, which selects the answers by the type that Smimea
// declares, and checks that it holds every SMIMEA answer.
#[test]
fn test_smimea_record_set() {
    // read the SMIMEA answers of M25 into a RecordSet
    let rrset = RecordSet::<Smimea>::from_msg(&M25[..]).expect("failed to read SMIMEA records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m25_smimea());
}

// Simulates a malformed first SMIMEA answer by shrinking its rdata length to
// 3, which leaves no room for the association data, and checks that the
// records iterator returns the error once and then stops.
#[test]
fn test_smimea_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M25;
    msg[39..41].copy_from_slice(&[0x00, 0x03]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two OPENPGPKEY answers of M26, in message order.
fn m26_openpgpkey() -> Vec<Openpgpkey> {
    vec![
        Openpgpkey {
            public_key: vec![
                0x98, 0x33, 0x04, 0x61, 0xb1, 0xb5, 0xe9, 0x16, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01,
                0xda, 0x47, 0x0f, 0x01, 0x01, 0x07, 0x40, 0x48,
            ],
        },
        Openpgpkey {
            public_key: vec![0x00],
        },
    ]
}

// Reads the two OPENPGPKEY answers of M26 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_openpgpkey_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M26[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::OPENPGPKEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Openpgpkey>(header.marker())
                .expect("failed to read OPENPGPKEY record data"),
        );
    }

    // the first answer starts a key packet, the second holds one octet
    assert_eq!(records, m26_openpgpkey());
}

// Reads M26 through the records iterator of MessageIterator and checks that it
// returns both OPENPGPKEY answers as RecordData::Openpgpkey.
#[test]
fn test_openpgpkey_records_iterator() {
    let mi = MessageIterator::new(&M26[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the OPENPGPKEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::OPENPGPKEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m26_openpgpkey()
        .into_iter()
        .map(RecordData::Openpgpkey)
        .collect();
    assert_eq!(rdata, expected);
}

// Reads M26 as a RecordSet, which selects the answers by the type that Openpgpkey
// declares, and checks that it holds every OPENPGPKEY answer.
#[test]
fn test_openpgpkey_record_set() {
    // read the OPENPGPKEY answers of M26 into a RecordSet
    let rrset =
        RecordSet::<Openpgpkey>::from_msg(&M26[..]).expect("failed to read OPENPGPKEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m26_openpgpkey());
}

// Simulates a malformed first OPENPGPKEY answer by shrinking its rdata length
// to 0, which leaves no key, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_openpgpkey_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M26;
    msg[39..41].copy_from_slice(&[0x00, 0x00]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two URI answers of M27, in message order.
fn m27_uri() -> Vec<Uri> {
    vec![
        Uri {
            priority: 10,
            weight: 1,
            target: b"ftp://ftp1.example.com/public".to_vec(),
        },
        Uri {
            priority: 20,
            weight: 0,
            target: b"http://www.example.com/path".to_vec(),
        },
    ]
}

// Reads the two URI answers of M27 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_uri_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M27[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::URI);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Uri>(header.marker())
                .expect("failed to read URI record data"),
        );
    }

    // the first answer is the example of RFC 7553 section 5.1
    assert_eq!(records, m27_uri());
}

// Reads M27 through the records iterator of MessageIterator and checks that it
// returns both URI answers as RecordData::Uri.
#[test]
fn test_uri_records_iterator() {
    let mi = MessageIterator::new(&M27[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the URI answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::URI);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m27_uri().into_iter().map(RecordData::Uri).collect();
    assert_eq!(rdata, expected);
}

// Reads M27 as a RecordSet, which selects the answers by the type that Uri
// declares, and checks that it holds every URI answer.
#[test]
fn test_uri_record_set() {
    // read the URI answers of M27 into a RecordSet
    let rrset = RecordSet::<Uri>::from_msg(&M27[..]).expect("failed to read URI records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m27_uri());
}

// Simulates a malformed first URI answer by shrinking its rdata length to 4,
// which leaves no room for the target, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_uri_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M27;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two AFSDB answers of M28, in message order.
fn m28_afsdb() -> Vec<Afsdb> {
    vec![
        Afsdb {
            subtype: 1,
            hostname: Name::from_str("afs1.example.com.").unwrap(),
        },
        Afsdb {
            subtype: 2,
            hostname: Name::from_str("dce.example.net.").unwrap(),
        },
    ]
}

// Reads the two AFSDB answers of M28 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_afsdb_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M28[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::AFSDB);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Afsdb>(header.marker())
                .expect("failed to read AFSDB record data"),
        );
    }

    // the first hostname is compressed, the second written in full
    assert_eq!(records, m28_afsdb());
}

// Reads M28 through the records iterator of MessageIterator and checks that it
// returns both AFSDB answers as RecordData::Afsdb.
#[test]
fn test_afsdb_records_iterator() {
    let mi = MessageIterator::new(&M28[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the AFSDB answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::AFSDB);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m28_afsdb().into_iter().map(RecordData::Afsdb).collect();
    assert_eq!(rdata, expected);
}

// Reads M28 as a RecordSet, which selects the answers by the type that Afsdb
// declares, and checks that it holds every AFSDB answer.
#[test]
fn test_afsdb_record_set() {
    // read the AFSDB answers of M28 into a RecordSet
    let rrset = RecordSet::<Afsdb>::from_msg(&M28[..]).expect("failed to read AFSDB records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m28_afsdb());
}

// Simulates a malformed first AFSDB answer by shrinking its rdata length to 1,
// which cuts the subtype short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_afsdb_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M28;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NSAP answers of M29, in message order.
fn m29_nsap() -> Vec<Nsap> {
    vec![
        Nsap {
            address: vec![
                0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe1, 0x33, 0xff,
                0xff, 0xff, 0x00, 0x01, 0x61, 0x00,
            ],
        },
        Nsap {
            address: vec![
                0x47, 0x00, 0x05, 0x80, 0x00, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe1, 0x33, 0xff,
                0xff, 0xff, 0x00, 0x01, 0x62, 0x00,
            ],
        },
    ]
}

// Reads the two NSAP answers of M29 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_nsap_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M29[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NSAP);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nsap>(header.marker())
                .expect("failed to read NSAP record data"),
        );
    }

    // the two addresses differ in their second to last octet
    assert_eq!(records, m29_nsap());
}

// Reads M29 through the records iterator of MessageIterator and checks that it
// returns both NSAP answers as RecordData::Nsap.
#[test]
fn test_nsap_records_iterator() {
    let mi = MessageIterator::new(&M29[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NSAP answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NSAP);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m29_nsap().into_iter().map(RecordData::Nsap).collect();
    assert_eq!(rdata, expected);
}

// Reads M29 as a RecordSet, which selects the answers by the type that Nsap
// declares, and checks that it holds every NSAP answer.
#[test]
fn test_nsap_record_set() {
    // read the NSAP answers of M29 into a RecordSet
    let rrset = RecordSet::<Nsap>::from_msg(&M29[..]).expect("failed to read NSAP records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m29_nsap());
}

// Simulates a malformed first NSAP answer by shrinking its rdata length to 0,
// which leaves no address, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_nsap_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M29;
    msg[39..41].copy_from_slice(&[0x00, 0x00]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two KEY answers of M30, in message order.
fn m30_key() -> Vec<Key> {
    vec![
        Key {
            flags: KeyFlags::from(512),
            protocol: 3,
            algorithm: DnssecAlgorithm::ED25519,
            public_key: vec![
                0x97, 0x4d, 0x96, 0xa2, 0x2d, 0x22, 0x4b, 0xc0, 0x1a, 0xdb, 0x91, 0x50, 0x91, 0x47,
                0x7d, 0x44, 0xcc, 0xd9, 0x1c, 0x9a, 0x41, 0xa1, 0x14, 0x30, 0x01, 0x01, 0x17, 0xd5,
                0x2c, 0x59, 0x24, 0x0e,
            ],
        },
        Key {
            flags: KeyFlags::from(49664),
            protocol: 3,
            algorithm: DnssecAlgorithm::ED25519,
            public_key: vec![],
        },
    ]
}

// Reads the two KEY answers of M30 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_key_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M30[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::KEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Key>(header.marker())
                .expect("failed to read KEY record data"),
        );
    }

    // the first answer holds a key, the second the no-key flags and no key
    assert_eq!(records, m30_key());
}

// Reads M30 through the records iterator of MessageIterator and checks that it
// returns both KEY answers as RecordData::Key.
#[test]
fn test_key_records_iterator() {
    let mi = MessageIterator::new(&M30[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the KEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::KEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m30_key().into_iter().map(RecordData::Key).collect();
    assert_eq!(rdata, expected);
}

// Reads M30 as a RecordSet, which selects the answers by the type that Key
// declares, and checks that it holds every KEY answer.
#[test]
fn test_key_record_set() {
    // read the KEY answers of M30 into a RecordSet
    let rrset = RecordSet::<Key>::from_msg(&M30[..]).expect("failed to read KEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m30_key());
}

// Simulates a malformed first KEY answer by shrinking its rdata length to 3,
// which cuts the algorithm off, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_key_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M30;
    msg[39..41].copy_from_slice(&[0x00, 0x03]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two PX answers of M31, in message order.
fn m31_px() -> Vec<Px> {
    vec![
        Px {
            preference: 10,
            map822: Name::from_str("example.com.").unwrap(),
            mapx400: Name::from_str("PRMD-example.ADMD-p400.C-it.").unwrap(),
        },
        Px {
            preference: 50,
            map822: Name::from_str("example.net.").unwrap(),
            mapx400: Name::from_str("O-ab.PRMD-net2.ADMDb.C-it.").unwrap(),
        },
    ]
}

// Reads the two PX answers of M31 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_px_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M31[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::PX);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Px>(header.marker())
                .expect("failed to read PX record data"),
        );
    }

    // the first RFC 822 domain is a pointer to the owner, the second written in full
    assert_eq!(records, m31_px());
}

// Reads M31 through the records iterator of MessageIterator and checks that it
// returns both PX answers as RecordData::Px.
#[test]
fn test_px_records_iterator() {
    let mi = MessageIterator::new(&M31[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the PX answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::PX);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m31_px().into_iter().map(RecordData::Px).collect();
    assert_eq!(rdata, expected);
}

// Reads M31 as a RecordSet, which selects the answers by the type that Px
// declares, and checks that it holds every PX answer.
#[test]
fn test_px_record_set() {
    // read the PX answers of M31 into a RecordSet
    let rrset = RecordSet::<Px>::from_msg(&M31[..]).expect("failed to read PX records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m31_px());
}

// Simulates a malformed first PX answer by shrinking its rdata length to 4,
// which leaves no room for the X.400 part, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_px_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M31;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two GPOS answers of M32, in message order.
fn m32_gpos() -> Vec<Gpos> {
    vec![
        Gpos {
            latitude: b"-32.6882".to_vec(),
            longitude: b"116.8652".to_vec(),
            altitude: b"10.0".to_vec(),
        },
        Gpos {
            latitude: b"52.3740".to_vec(),
            longitude: b"4.8897".to_vec(),
            altitude: b"-2".to_vec(),
        },
    ]
}

// Reads the two GPOS answers of M32 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_gpos_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M32[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::GPOS);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Gpos>(header.marker())
                .expect("failed to read GPOS record data"),
        );
    }

    // the strings are kept as they are sent
    assert_eq!(records, m32_gpos());
}

// Reads M32 through the records iterator of MessageIterator and checks that it
// returns both GPOS answers as RecordData::Gpos.
#[test]
fn test_gpos_records_iterator() {
    let mi = MessageIterator::new(&M32[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the GPOS answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::GPOS);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m32_gpos().into_iter().map(RecordData::Gpos).collect();
    assert_eq!(rdata, expected);
}

// Reads M32 as a RecordSet, which selects the answers by the type that Gpos
// declares, and checks that it holds every GPOS answer.
#[test]
fn test_gpos_record_set() {
    // read the GPOS answers of M32 into a RecordSet
    let rrset = RecordSet::<Gpos>::from_msg(&M32[..]).expect("failed to read GPOS records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m32_gpos());
}

// Simulates a malformed first GPOS answer by shrinking its rdata length to 18,
// which leaves no room for the altitude, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_gpos_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M32;
    msg[39..41].copy_from_slice(&[0x00, 0x12]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two KX answers of M33, in message order.
fn m33_kx() -> Vec<Kx> {
    vec![
        Kx {
            preference: 10,
            exchanger: Name::from_str("kx.example.com.").unwrap(),
        },
        Kx {
            preference: 20,
            exchanger: Name::from_str("kx.example.net.").unwrap(),
        },
    ]
}

// Reads the two KX answers of M33 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_kx_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M33[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::KX);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Kx>(header.marker())
                .expect("failed to read KX record data"),
        );
    }

    // the first exchanger is compressed, the second written in full
    assert_eq!(records, m33_kx());
}

// Reads M33 through the records iterator of MessageIterator and checks that it
// returns both KX answers as RecordData::Kx.
#[test]
fn test_kx_records_iterator() {
    let mi = MessageIterator::new(&M33[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the KX answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::KX);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m33_kx().into_iter().map(RecordData::Kx).collect();
    assert_eq!(rdata, expected);
}

// Reads M33 as a RecordSet, which selects the answers by the type that Kx
// declares, and checks that it holds every KX answer.
#[test]
fn test_kx_record_set() {
    // read the KX answers of M33 into a RecordSet
    let rrset = RecordSet::<Kx>::from_msg(&M33[..]).expect("failed to read KX records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m33_kx());
}

// Simulates a malformed first KX answer by shrinking its rdata length to 1,
// which cuts the preference short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_kx_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M33;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two APL answers of M34, in message order.
fn m34_apl() -> Vec<Apl> {
    let item = |negation, prefix, address| AplItem {
        negation,
        prefix,
        address,
    };
    vec![
        Apl {
            items: vec![
                item(false, 21, AplAddress::Ipv4(Ipv4Addr::new(192, 168, 32, 0))),
                item(true, 28, AplAddress::Ipv4(Ipv4Addr::new(192, 168, 38, 0))),
            ],
        },
        Apl {
            items: vec![
                item(false, 4, AplAddress::Ipv4(Ipv4Addr::new(224, 0, 0, 0))),
                item(
                    false,
                    8,
                    AplAddress::Ipv6(Ipv6Addr::from_str("ff00::").unwrap()),
                ),
            ],
        },
    ]
}

// Reads the two APL answers of M34 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_apl_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M34[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::APL);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Apl>(header.marker())
                .expect("failed to read APL record data"),
        );
    }

    // the first answer holds two IPv4 prefixes, the second an IPv4 and an IPv6 prefix
    assert_eq!(records, m34_apl());
}

// Reads M34 through the records iterator of MessageIterator and checks that it
// returns both APL answers as RecordData::Apl.
#[test]
fn test_apl_records_iterator() {
    let mi = MessageIterator::new(&M34[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the APL answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::APL);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m34_apl().into_iter().map(RecordData::Apl).collect();
    assert_eq!(rdata, expected);
}

// Reads M34 as a RecordSet, which selects the answers by the type that Apl
// declares, and checks that it holds every APL answer.
#[test]
fn test_apl_record_set() {
    // read the APL answers of M34 into a RecordSet
    let rrset = RecordSet::<Apl>::from_msg(&M34[..]).expect("failed to read APL records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m34_apl());
}

// Simulates a malformed first APL answer by shrinking its rdata length to 9,
// which cuts the second item short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_apl_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M34;
    msg[39..41].copy_from_slice(&[0x00, 0x09]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two CSYNC answers of M35, in message order.
fn m35_csync() -> Vec<Csync> {
    vec![
        Csync {
            soa_serial: 66,
            flags: CsyncFlags::from(3),
            types: vec![Type::A, Type::NS, Type::AAAA],
        },
        Csync {
            soa_serial: 2026122901,
            flags: CsyncFlags::IMMEDIATE,
            types: vec![Type::NS],
        },
    ]
}

// Reads the two CSYNC answers of M35 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_csync_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M35[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::CSYNC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Csync>(header.marker())
                .expect("failed to read CSYNC record data"),
        );
    }

    // the first answer sets both flags, the second only the immediate flag
    assert_eq!(records, m35_csync());
}

// Reads M35 through the records iterator of MessageIterator and checks that it
// returns both CSYNC answers as RecordData::Csync.
#[test]
fn test_csync_records_iterator() {
    let mi = MessageIterator::new(&M35[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the CSYNC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::CSYNC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m35_csync().into_iter().map(RecordData::Csync).collect();
    assert_eq!(rdata, expected);
}

// Reads M35 as a RecordSet, which selects the answers by the type that Csync
// declares, and checks that it holds every CSYNC answer.
#[test]
fn test_csync_record_set() {
    // read the CSYNC answers of M35 into a RecordSet
    let rrset = RecordSet::<Csync>::from_msg(&M35[..]).expect("failed to read CSYNC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m35_csync());
}

// Simulates a malformed first CSYNC answer by shrinking its rdata length to 5,
// which cuts the flags short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_csync_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M35;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two ZONEMD answers of M36, in message order.
fn m36_zonemd() -> Vec<Zonemd> {
    vec![
        Zonemd {
            serial: 2018031900,
            scheme: ZonemdScheme::SIMPLE,
            hash_algorithm: ZonemdHashAlgorithm::SHA384,
            digest: vec![
                0x62, 0xe6, 0xcf, 0x51, 0xb0, 0x2e, 0x54, 0xb9, 0xb5, 0xf9, 0x67, 0xd5, 0x47, 0xce,
                0x43, 0x13, 0x67, 0x92, 0x90, 0x1f, 0x9f, 0x88, 0xe6, 0x37, 0x49, 0x3d, 0xaa, 0xf4,
                0x01, 0xc9, 0x2c, 0x27, 0x9d, 0xd1, 0x0f, 0x0e, 0xdb, 0x1c, 0x56, 0xf8, 0x08, 0x02,
                0x11, 0xf8, 0x48, 0x0e, 0xe3, 0x06,
            ],
        },
        Zonemd {
            serial: 2018031900,
            scheme: ZonemdScheme::SIMPLE,
            hash_algorithm: ZonemdHashAlgorithm::SHA512,
            digest: vec![
                0x08, 0xcf, 0xa1, 0x11, 0x5c, 0x7b, 0x94, 0x8c, 0x41, 0x63, 0xa9, 0x01, 0x27, 0x03,
                0x95, 0xea, 0x22, 0x6a, 0x93, 0x0c, 0xd2, 0xcb, 0xcf, 0x2f, 0xa9, 0xa5, 0xe6, 0xeb,
                0x85, 0xf3, 0x7c, 0x8a, 0x4e, 0x11, 0x4d, 0x88, 0x4e, 0x66, 0xf1, 0x76, 0xea, 0xb1,
                0x21, 0xcb, 0x02, 0xdb, 0x7d, 0x65, 0x2e, 0x0c, 0xc4, 0x82, 0x7e, 0x7a, 0x32, 0x04,
                0xf1, 0x66, 0xb4, 0x7e, 0x56, 0x13, 0xfd, 0x27,
            ],
        },
    ]
}

// Reads the two ZONEMD answers of M36 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_zonemd_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M36[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::ZONEMD);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Zonemd>(header.marker())
                .expect("failed to read ZONEMD record data"),
        );
    }

    // the first answer holds a SHA-384 digest, the second a SHA-512 digest
    assert_eq!(records, m36_zonemd());
}

// Reads M36 through the records iterator of MessageIterator and checks that it
// returns both ZONEMD answers as RecordData::Zonemd.
#[test]
fn test_zonemd_records_iterator() {
    let mi = MessageIterator::new(&M36[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the ZONEMD answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::ZONEMD);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m36_zonemd().into_iter().map(RecordData::Zonemd).collect();
    assert_eq!(rdata, expected);
}

// Reads M36 as a RecordSet, which selects the answers by the type that Zonemd
// declares, and checks that it holds every ZONEMD answer.
#[test]
fn test_zonemd_record_set() {
    // read the ZONEMD answers of M36 into a RecordSet
    let rrset = RecordSet::<Zonemd>::from_msg(&M36[..]).expect("failed to read ZONEMD records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m36_zonemd());
}

// Simulates a malformed first ZONEMD answer by shrinking its rdata length to
// 53, which cuts the last octet off its SHA-384 digest, and checks that the
// records iterator returns the error once and then stops.
#[test]
fn test_zonemd_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M36;
    msg[39..41].copy_from_slice(&[0x00, 0x35]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The HIT of the two HIP answers of M37, the example of RFC 8005 section 7.
const M37_HIT: [u8; 16] = [
    0x20, 0x01, 0x00, 0x10, 0x7b, 0x1a, 0x74, 0xdf, 0x36, 0x56, 0x39, 0xcc, 0x39, 0xf1, 0xd5, 0x78,
];

// The RSA key of the two HIP answers of M37, the example of RFC 8005 section 7.
const M37_KEY: [u8; 132] = [
    0x03, 0x01, 0x00, 0x01, 0xb7, 0x71, 0xca, 0x13, 0x6e, 0x4a, 0xeb, 0x5c, 0xe4, 0x43, 0x33, 0xc5,
    0x3b, 0x3d, 0x2c, 0x13, 0xc2, 0x22, 0x43, 0x85, 0x1f, 0xc7, 0x08, 0xbc, 0xce, 0x29, 0xf7, 0xe2,
    0xeb, 0x57, 0x87, 0xb5, 0xf5, 0x6c, 0xca, 0xd3, 0x4f, 0x82, 0x23, 0xac, 0xc1, 0x09, 0x04, 0xdd,
    0xb5, 0x6b, 0x2e, 0xc4, 0xa6, 0xd6, 0x23, 0x2f, 0x3b, 0x50, 0xea, 0x09, 0x4f, 0x09, 0x14, 0xb3,
    0xb9, 0x41, 0xbb, 0xe5, 0x29, 0xaf, 0x58, 0x2c, 0x36, 0xbb, 0xad, 0xef, 0xda, 0xf2, 0xad, 0xaf,
    0x9b, 0x49, 0x11, 0x90, 0x6f, 0x5b, 0x25, 0x22, 0x60, 0x3c, 0x61, 0x52, 0x72, 0xb8, 0x80, 0xec,
    0x8f, 0xb9, 0x30, 0xcc, 0x6e, 0xe3, 0x9c, 0x44, 0x4d, 0xaa, 0x75, 0xb1, 0x67, 0x8f, 0x00, 0x5a,
    0x4b, 0x24, 0x99, 0xd1, 0xda, 0x54, 0x33, 0xf8, 0x05, 0xc7, 0xa5, 0xad, 0x32, 0x37, 0xac, 0xc5,
    0xdd, 0x5c, 0x5e, 0x43,
];

// The two HIP answers of M37, in message order.
fn m37_hip() -> Vec<Hip> {
    vec![
        Hip {
            hit: M37_HIT.to_vec(),
            algorithm: IpseckeyAlgorithm::RSA,
            public_key: M37_KEY.to_vec(),
            rendezvous_servers: vec![],
        },
        Hip {
            hit: M37_HIT.to_vec(),
            algorithm: IpseckeyAlgorithm::RSA,
            public_key: M37_KEY.to_vec(),
            rendezvous_servers: vec![
                Name::from_str("rvs1.example.com.").unwrap(),
                Name::from_str("rvs2.example.com.").unwrap(),
            ],
        },
    ]
}

// Reads the two HIP answers of M37 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_hip_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M37[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::HIP);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Hip>(header.marker())
                .expect("failed to read HIP record data"),
        );
    }

    // the first answer lists no rendezvous servers, the second two
    assert_eq!(records, m37_hip());
}

// Reads M37 through the records iterator of MessageIterator and checks that it
// returns both HIP answers as RecordData::Hip.
#[test]
fn test_hip_records_iterator() {
    let mi = MessageIterator::new(&M37[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the HIP answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::HIP);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m37_hip().into_iter().map(RecordData::Hip).collect();
    assert_eq!(rdata, expected);
}

// Reads M37 as a RecordSet, which selects the answers by the type that Hip
// declares, and checks that it holds every HIP answer.
#[test]
fn test_hip_record_set() {
    // read the HIP answers of M37 into a RecordSet
    let rrset = RecordSet::<Hip>::from_msg(&M37[..]).expect("failed to read HIP records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m37_hip());
}

// Simulates a malformed first HIP answer by shrinking its rdata length to 3,
// which cuts the fixed fields short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_hip_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M37;
    msg[39..41].copy_from_slice(&[0x00, 0x03]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DSYNC answers of M38, in message order.
fn m38_dsync() -> Vec<Dsync> {
    vec![
        Dsync {
            rrtype: Type::CDS,
            scheme: DsyncScheme::NOTIFY,
            port: 5359,
            target: Name::from_str("cds-scanner.example.net.").unwrap(),
        },
        Dsync {
            rrtype: Type::CSYNC,
            scheme: DsyncScheme::NOTIFY,
            port: 5360,
            target: Name::from_str("csync-scanner.example.net.").unwrap(),
        },
    ]
}

// Reads the two DSYNC answers of M38 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_dsync_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M38[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DSYNC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Dsync>(header.marker())
                .expect("failed to read DSYNC record data"),
        );
    }

    // the first target is written in full, the second compressed
    assert_eq!(records, m38_dsync());
}

// Reads M38 through the records iterator of MessageIterator and checks that it
// returns both DSYNC answers as RecordData::Dsync.
#[test]
fn test_dsync_records_iterator() {
    let mi = MessageIterator::new(&M38[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the DSYNC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DSYNC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m38_dsync().into_iter().map(RecordData::Dsync).collect();
    assert_eq!(rdata, expected);
}

// Reads M38 as a RecordSet, which selects the answers by the type that Dsync
// declares, and checks that it holds every DSYNC answer.
#[test]
fn test_dsync_record_set() {
    // read the DSYNC answers of M38 into a RecordSet
    let rrset = RecordSet::<Dsync>::from_msg(&M38[..]).expect("failed to read DSYNC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m38_dsync());
}

// Simulates a malformed first DSYNC answer by shrinking its rdata length to 4,
// which cuts the port short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_dsync_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M38;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NID answers of M39, in message order.
fn m39_nid() -> Vec<Nid> {
    vec![
        Nid {
            preference: 10,
            node_id: 0x0014_4fff_ff20_ee64,
        },
        Nid {
            preference: 20,
            node_id: 0x0015_5fff_ff21_ee65,
        },
    ]
}

// Reads the two NID answers of M39 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_nid_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M39[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NID);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nid>(header.marker())
                .expect("failed to read NID record data"),
        );
    }

    // both node identifiers read as 64-bit values
    assert_eq!(records, m39_nid());
}

// Reads M39 through the records iterator of MessageIterator and checks that it
// returns both NID answers as RecordData::Nid.
#[test]
fn test_nid_records_iterator() {
    let mi = MessageIterator::new(&M39[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the NID answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NID);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m39_nid().into_iter().map(RecordData::Nid).collect();
    assert_eq!(rdata, expected);
}

// Reads M39 as a RecordSet, which selects the answers by the type that Nid
// declares, and checks that it holds every NID answer.
#[test]
fn test_nid_record_set() {
    // read the NID answers of M39 into a RecordSet
    let rrset = RecordSet::<Nid>::from_msg(&M39[..]).expect("failed to read NID records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m39_nid());
}

// Simulates a malformed first NID answer by shrinking its rdata length to 9,
// which cuts the node identifier short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_nid_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M39;
    msg[39..41].copy_from_slice(&[0x00, 0x09]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two L32 answers of M40, in message order.
fn m40_l32() -> Vec<L32> {
    vec![
        L32 {
            preference: 10,
            locator32: Ipv4Addr::new(10, 1, 2, 0),
        },
        L32 {
            preference: 20,
            locator32: Ipv4Addr::new(10, 1, 4, 0),
        },
    ]
}

// Reads the two L32 answers of M40 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_l32_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M40[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::L32);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<L32>(header.marker())
                .expect("failed to read L32 record data"),
        );
    }

    // both locators read as IPv4 addresses
    assert_eq!(records, m40_l32());
}

// Reads M40 through the records iterator of MessageIterator and checks that it
// returns both L32 answers as RecordData::L32.
#[test]
fn test_l32_records_iterator() {
    let mi = MessageIterator::new(&M40[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the L32 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::L32);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m40_l32().into_iter().map(RecordData::L32).collect();
    assert_eq!(rdata, expected);
}

// Reads M40 as a RecordSet, which selects the answers by the type that L32
// declares, and checks that it holds every L32 answer.
#[test]
fn test_l32_record_set() {
    // read the L32 answers of M40 into a RecordSet
    let rrset = RecordSet::<L32>::from_msg(&M40[..]).expect("failed to read L32 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m40_l32());
}

// Simulates a malformed first L32 answer by shrinking its rdata length to 5,
// which cuts the locator short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_l32_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M40;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two L64 answers of M41, in message order.
fn m41_l64() -> Vec<L64> {
    vec![
        L64 {
            preference: 10,
            locator64: 0x2001_0db8_1140_1000,
        },
        L64 {
            preference: 20,
            locator64: 0x2001_0db8_2140_2000,
        },
    ]
}

// Reads the two L64 answers of M41 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_l64_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M41[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::L64);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<L64>(header.marker())
                .expect("failed to read L64 record data"),
        );
    }

    // both locators read as 64-bit values
    assert_eq!(records, m41_l64());
}

// Reads M41 through the records iterator of MessageIterator and checks that it
// returns both L64 answers as RecordData::L64.
#[test]
fn test_l64_records_iterator() {
    let mi = MessageIterator::new(&M41[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the L64 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::L64);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m41_l64().into_iter().map(RecordData::L64).collect();
    assert_eq!(rdata, expected);
}

// Reads M41 as a RecordSet, which selects the answers by the type that L64
// declares, and checks that it holds every L64 answer.
#[test]
fn test_l64_record_set() {
    // read the L64 answers of M41 into a RecordSet
    let rrset = RecordSet::<L64>::from_msg(&M41[..]).expect("failed to read L64 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m41_l64());
}

// Simulates a malformed first L64 answer by shrinking its rdata length to 9,
// which cuts the locator short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_l64_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M41;
    msg[39..41].copy_from_slice(&[0x00, 0x09]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two LP answers of M42, in message order.
fn m42_lp() -> Vec<Lp> {
    vec![
        Lp {
            preference: 10,
            fqdn: Name::from_str("l64-subnet1.example.com.").unwrap(),
        },
        Lp {
            preference: 20,
            fqdn: Name::from_str("l32-subnet1.example.com.").unwrap(),
        },
    ]
}

// Reads the two LP answers of M42 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_lp_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M42[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::LP);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Lp>(header.marker())
                .expect("failed to read LP record data"),
        );
    }

    // the first name is written in full, the second compressed
    assert_eq!(records, m42_lp());
}

// Reads M42 through the records iterator of MessageIterator and checks that it
// returns both LP answers as RecordData::Lp.
#[test]
fn test_lp_records_iterator() {
    let mi = MessageIterator::new(&M42[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the LP answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::LP);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m42_lp().into_iter().map(RecordData::Lp).collect();
    assert_eq!(rdata, expected);
}

// Reads M42 as a RecordSet, which selects the answers by the type that Lp
// declares, and checks that it holds every LP answer.
#[test]
fn test_lp_record_set() {
    // read the LP answers of M42 into a RecordSet
    let rrset = RecordSet::<Lp>::from_msg(&M42[..]).expect("failed to read LP records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m42_lp());
}

// Simulates a malformed first LP answer by shrinking its rdata length to 1,
// which cuts the preference short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_lp_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M42;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two EUI48 answers of M43, in message order.
fn m43_eui48() -> Vec<Eui48> {
    vec![
        Eui48 {
            address: [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a],
        },
        Eui48 {
            address: [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2b],
        },
    ]
}

// Reads the two EUI48 answers of M43 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_eui48_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M43[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::EUI48);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Eui48>(header.marker())
                .expect("failed to read EUI48 record data"),
        );
    }

    // both addresses keep their octets in message order
    assert_eq!(records, m43_eui48());
}

// Reads M43 through the records iterator of MessageIterator and checks that it
// returns both EUI48 answers as RecordData::Eui48.
#[test]
fn test_eui48_records_iterator() {
    let mi = MessageIterator::new(&M43[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the EUI48 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::EUI48);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m43_eui48().into_iter().map(RecordData::Eui48).collect();
    assert_eq!(rdata, expected);
}

// Reads M43 as a RecordSet, which selects the answers by the type that Eui48
// declares, and checks that it holds every EUI48 answer.
#[test]
fn test_eui48_record_set() {
    // read the EUI48 answers of M43 into a RecordSet
    let rrset = RecordSet::<Eui48>::from_msg(&M43[..]).expect("failed to read EUI48 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m43_eui48());
}

// Simulates a malformed first EUI48 answer by shrinking its rdata length to 5,
// which cuts the address short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_eui48_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M43;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two EUI64 answers of M44, in message order.
fn m44_eui64() -> Vec<Eui64> {
    vec![
        Eui64 {
            address: [0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2a],
        },
        Eui64 {
            address: [0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2b],
        },
    ]
}

// Reads the two EUI64 answers of M44 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_eui64_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M44[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::EUI64);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Eui64>(header.marker())
                .expect("failed to read EUI64 record data"),
        );
    }

    // both addresses keep their octets in message order
    assert_eq!(records, m44_eui64());
}

// Reads M44 through the records iterator of MessageIterator and checks that it
// returns both EUI64 answers as RecordData::Eui64.
#[test]
fn test_eui64_records_iterator() {
    let mi = MessageIterator::new(&M44[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the EUI64 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::EUI64);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m44_eui64().into_iter().map(RecordData::Eui64).collect();
    assert_eq!(rdata, expected);
}

// Reads M44 as a RecordSet, which selects the answers by the type that Eui64
// declares, and checks that it holds every EUI64 answer.
#[test]
fn test_eui64_record_set() {
    // read the EUI64 answers of M44 into a RecordSet
    let rrset = RecordSet::<Eui64>::from_msg(&M44[..]).expect("failed to read EUI64 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m44_eui64());
}

// Simulates a malformed first EUI64 answer by shrinking its rdata length to 7,
// which cuts the address short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_eui64_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M44;
    msg[39..41].copy_from_slice(&[0x00, 0x07]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// Builds the RESINFO pair of key and value.
fn resinfo_pair(key: &[u8], value: Option<&[u8]>) -> ResinfoPair {
    ResinfoPair {
        key: key.to_vec(),
        value: value.map(<[u8]>::to_vec),
    }
}

// The two RESINFO answers of M45, in message order.
fn m45_resinfo() -> Vec<Resinfo> {
    vec![
        Resinfo {
            pairs: vec![
                resinfo_pair(b"qnamemin", None),
                resinfo_pair(b"exterr", Some(b"15-17")),
                resinfo_pair(b"infourl", Some(b"https://resolver.example.com/guide")),
            ],
        },
        Resinfo {
            pairs: vec![
                resinfo_pair(b"qnamemin", None),
                resinfo_pair(b"temp-hint", Some(b"1")),
            ],
        },
    ]
}

// Reads the two RESINFO answers of M45 with MessageReader, record header first
// and record data second, and checks the fields of each.
#[test]
fn test_resinfo_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M45[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::RESINFO);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Resinfo>(header.marker())
                .expect("failed to read RESINFO record data"),
        );
    }

    // each string reads as one pair, split at its first "="
    assert_eq!(records, m45_resinfo());
}

// Reads M45 through the records iterator of MessageIterator and checks that it
// returns both RESINFO answers as RecordData::Resinfo.
#[test]
fn test_resinfo_records_iterator() {
    let mi = MessageIterator::new(&M45[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the two records are the RESINFO answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::RESINFO);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m45_resinfo().into_iter().map(RecordData::Resinfo).collect();
    assert_eq!(rdata, expected);
}

// Reads M45 as a RecordSet, which selects the answers by the type that Resinfo
// declares, and checks that it holds every RESINFO answer.
#[test]
fn test_resinfo_record_set() {
    // read the RESINFO answers of M45 into a RecordSet
    let rrset = RecordSet::<Resinfo>::from_msg(&M45[..]).expect("failed to read RESINFO records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m45_resinfo());
}

// Simulates a malformed first RESINFO answer by shrinking its rdata length to 5,
// which ends it inside its first string, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_resinfo_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M45;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two X25 answers of M46, in message order.
fn m46_x25() -> Vec<X25> {
    vec![
        X25 {
            psdn_address: b"311061700956".to_vec(),
        },
        X25 {
            psdn_address: b"234219200300".to_vec(),
        },
    ]
}

// Reads the two X25 answers of M46 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_x25_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M46[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::X25);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<X25>(header.marker())
                .expect("failed to read X25 record data"),
        );
    }

    // both addresses keep their digits in message order
    assert_eq!(records, m46_x25());
}

// Reads M46 through the records iterator of MessageIterator and checks that it
// returns every X25 answer as RecordData::X25.
#[test]
fn test_x25_records_iterator() {
    let mi = MessageIterator::new(&M46[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the X25 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::X25);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m46_x25().into_iter().map(RecordData::X25).collect();
    assert_eq!(rdata, expected);
}

// Reads M46 as a RecordSet, which selects the answers by the type that X25
// declares, and checks that it holds every X25 answer.
#[test]
fn test_x25_record_set() {
    // read the X25 answers of M46 into a RecordSet
    let rrset = RecordSet::<X25>::from_msg(&M46[..]).expect("failed to read X25 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m46_x25());
}

// Simulates a malformed first X25 answer by shrinking its rdata length to 5,
// which cuts the PSDN address short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_x25_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M46;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two ISDN answers of M47, in message order.
fn m47_isdn() -> Vec<Isdn> {
    vec![
        Isdn {
            isdn_address: b"150862028003217".to_vec(),
            sa: None,
        },
        Isdn {
            isdn_address: b"150862028003217".to_vec(),
            sa: Some(b"004".to_vec()),
        },
    ]
}

// Reads the two ISDN answers of M47 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_isdn_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M47[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::ISDN);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Isdn>(header.marker())
                .expect("failed to read ISDN record data"),
        );
    }

    // the first answer holds no subaddress, the second one holds one
    assert_eq!(records, m47_isdn());
}

// Reads M47 through the records iterator of MessageIterator and checks that it
// returns every ISDN answer as RecordData::Isdn.
#[test]
fn test_isdn_records_iterator() {
    let mi = MessageIterator::new(&M47[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the ISDN answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::ISDN);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m47_isdn().into_iter().map(RecordData::Isdn).collect();
    assert_eq!(rdata, expected);
}

// Reads M47 as a RecordSet, which selects the answers by the type that Isdn
// declares, and checks that it holds every ISDN answer.
#[test]
fn test_isdn_record_set() {
    // read the ISDN answers of M47 into a RecordSet
    let rrset = RecordSet::<Isdn>::from_msg(&M47[..]).expect("failed to read ISDN records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m47_isdn());
}

// Simulates a malformed first ISDN answer by shrinking its rdata length to 5,
// which cuts the ISDN address short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_isdn_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M47;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two RT answers of M48, in message order.
fn m48_rt() -> Vec<Rt> {
    vec![
        Rt {
            preference: 2,
            intermediate_host: Name::from_str("relay.example.com.").unwrap(),
        },
        Rt {
            preference: 10,
            intermediate_host: Name::from_str("net.example.com.").unwrap(),
        },
    ]
}

// Reads the two RT answers of M48 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_rt_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M48[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::RT);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Rt>(header.marker())
                .expect("failed to read RT record data"),
        );
    }

    // both routes keep their preference, and the compressed host name is expanded
    assert_eq!(records, m48_rt());
}

// Reads M48 through the records iterator of MessageIterator and checks that it
// returns every RT answer as RecordData::Rt.
#[test]
fn test_rt_records_iterator() {
    let mi = MessageIterator::new(&M48[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the RT answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::RT);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m48_rt().into_iter().map(RecordData::Rt).collect();
    assert_eq!(rdata, expected);
}

// Reads M48 as a RecordSet, which selects the answers by the type that Rt
// declares, and checks that it holds every RT answer.
#[test]
fn test_rt_record_set() {
    // read the RT answers of M48 into a RecordSet
    let rrset = RecordSet::<Rt>::from_msg(&M48[..]).expect("failed to read RT records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m48_rt());
}

// Simulates a malformed first RT answer by shrinking its rdata length to 5,
// which cuts the intermediate host short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_rt_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M48;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NSAP-PTR answers of M49, in message order.
fn m49_nsap_ptr() -> Vec<NsapPtr> {
    vec![
        NsapPtr {
            owner: Name::from_str("foo.example.com.").unwrap(),
        },
        NsapPtr {
            owner: Name::from_str("bar.example.com.").unwrap(),
        },
    ]
}

// Reads the two NSAP-PTR answers of M49 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_nsap_ptr_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M49[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NSAP_PTR);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<NsapPtr>(header.marker())
                .expect("failed to read NSAP-PTR record data"),
        );
    }

    // both names are read, and the compressed one is expanded
    assert_eq!(records, m49_nsap_ptr());
}

// Reads M49 through the records iterator of MessageIterator and checks that it
// returns every NSAP-PTR answer as RecordData::NsapPtr.
#[test]
fn test_nsap_ptr_records_iterator() {
    let mi = MessageIterator::new(&M49[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the NSAP-PTR answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NSAP_PTR);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m49_nsap_ptr()
        .into_iter()
        .map(RecordData::NsapPtr)
        .collect();
    assert_eq!(rdata, expected);
}

// Reads M49 as a RecordSet, which selects the answers by the type that NsapPtr
// declares, and checks that it holds every NSAP-PTR answer.
#[test]
fn test_nsap_ptr_record_set() {
    // read the NSAP-PTR answers of M49 into a RecordSet
    let rrset = RecordSet::<NsapPtr>::from_msg(&M49[..]).expect("failed to read NSAP-PTR records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m49_nsap_ptr());
}

// Simulates a malformed first NSAP-PTR answer by shrinking its rdata length to
// 5, which cuts the name short, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_nsap_ptr_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M49;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two SIG answers of M50, in message order.
fn m50_sig() -> Vec<Sig> {
    vec![
        Sig {
            type_covered: Type::A,
            algorithm: DnssecAlgorithm::ED25519,
            labels: 2,
            original_ttl: 300,
            signature_expiration: 0x6b34d620,
            signature_inception: 0x6b34d4f4,
            key_tag: 12345,
            signer_name: Name::from_str("example.com.").unwrap(),
            signature: vec![1, 2, 3],
        },
        Sig {
            type_covered: Type::TXT,
            algorithm: DnssecAlgorithm::ED25519,
            labels: 2,
            original_ttl: 600,
            signature_expiration: 0x6b34d620,
            signature_inception: 0x6b34d4f4,
            key_tag: 12345,
            signer_name: Name::from_str("example.com.").unwrap(),
            signature: vec![4, 5, 6],
        },
    ]
}

// Reads the two SIG answers of M50 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_sig_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M50[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::SIG);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Sig>(header.marker())
                .expect("failed to read SIG record data"),
        );
    }

    // both signatures are read, and the compressed signer name is expanded
    assert_eq!(records, m50_sig());
}

// Reads M50 through the records iterator of MessageIterator and checks that it
// returns every SIG answer as RecordData::Sig.
#[test]
fn test_sig_records_iterator() {
    let mi = MessageIterator::new(&M50[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the SIG answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::SIG);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m50_sig().into_iter().map(RecordData::Sig).collect();
    assert_eq!(rdata, expected);
}

// Reads M50 as a RecordSet, which selects the answers by the type that Sig
// declares, and checks that it holds every SIG answer.
#[test]
fn test_sig_record_set() {
    // read the SIG answers of M50 into a RecordSet
    let rrset = RecordSet::<Sig>::from_msg(&M50[..]).expect("failed to read SIG records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m50_sig());
}

// Simulates a malformed first SIG answer by shrinking its rdata length to 20,
// which leaves no signature, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_sig_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M50;
    msg[39..41].copy_from_slice(&[0x00, 0x14]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NXT answers of M51, in message order.
fn m51_nxt() -> Vec<Nxt> {
    vec![
        Nxt {
            next_domain_name: Name::from_str("big.example.com.").unwrap(),
            types: vec![Type::A, Type::MX, Type::SIG, Type::NXT],
        },
        Nxt {
            next_domain_name: Name::from_str("store.example.com.").unwrap(),
            types: vec![Type::NXT],
        },
    ]
}

// Reads the two NXT answers of M51 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_nxt_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M51[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NXT);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nxt>(header.marker())
                .expect("failed to read NXT record data"),
        );
    }

    // both records list their types, and the compressed next domain name is
    // expanded
    assert_eq!(records, m51_nxt());
}

// Reads M51 through the records iterator of MessageIterator and checks that it
// returns every NXT answer as RecordData::Nxt.
#[test]
fn test_nxt_records_iterator() {
    let mi = MessageIterator::new(&M51[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the NXT answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NXT);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m51_nxt().into_iter().map(RecordData::Nxt).collect();
    assert_eq!(rdata, expected);
}

// Reads M51 as a RecordSet, which selects the answers by the type that Nxt
// declares, and checks that it holds every NXT answer.
#[test]
fn test_nxt_record_set() {
    // read the NXT answers of M51 into a RecordSet
    let rrset = RecordSet::<Nxt>::from_msg(&M51[..]).expect("failed to read NXT records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m51_nxt());
}

// Simulates a malformed first NXT answer by setting bit 0 of its type bit map,
// which marks a format that RFC 2535 does not define, and checks that the
// records iterator returns the error once and then stops.
#[test]
fn test_nxt_records_iterator_malformed() {
    // the type bit map of the first answer starts at offset 47
    let mut msg = M51;
    msg[47] |= 0x80;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::BAD_RECORD_DATA));
    assert!(records.next().is_none());
}

// The two A6 answers of M52, in message order.
fn m52_a6() -> Vec<A6> {
    vec![
        A6 {
            prefix_len: 64,
            address_suffix: Ipv6Addr::from_str("::1234:5678:9abc:def0").unwrap(),
            prefix_name: Some(Name::from_str("subnet-1.example.com.").unwrap()),
        },
        A6 {
            prefix_len: 0,
            address_suffix: Ipv6Addr::from_str("2001:db8::1").unwrap(),
            prefix_name: None,
        },
    ]
}

// Reads the two A6 answers of M52 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_a6_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M52[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::A6);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<A6>(header.marker())
                .expect("failed to read A6 record data"),
        );
    }

    // the first answer holds a suffix and a prefix name, the second one the
    // whole address
    assert_eq!(records, m52_a6());
}

// Reads M52 through the records iterator of MessageIterator and checks that it
// returns every A6 answer as RecordData::A6.
#[test]
fn test_a6_records_iterator() {
    let mi = MessageIterator::new(&M52[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the A6 answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::A6);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m52_a6().into_iter().map(RecordData::A6).collect();
    assert_eq!(rdata, expected);
}

// Reads M52 as a RecordSet, which selects the answers by the type that A6
// declares, and checks that it holds every A6 answer.
#[test]
fn test_a6_record_set() {
    // read the A6 answers of M52 into a RecordSet
    let rrset = RecordSet::<A6>::from_msg(&M52[..]).expect("failed to read A6 records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m52_a6());
}

// Simulates a malformed first A6 answer by raising its prefix length to 129,
// above the 128 bits of an address, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_a6_records_iterator_malformed() {
    // the prefix length of the first answer is the octet at offset 41
    let mut msg = M52;
    msg[41] = 129;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::BAD_RECORD_DATA));
    assert!(records.next().is_none());
}

// The two AMTRELAY answers of M53, in message order.
fn m53_amtrelay() -> Vec<Amtrelay> {
    vec![
        Amtrelay {
            precedence: 10,
            discovery_optional: false,
            relay: AmtrelayRelay::Ipv4(Ipv4Addr::new(203, 0, 113, 15)),
        },
        Amtrelay {
            precedence: 128,
            discovery_optional: true,
            relay: AmtrelayRelay::Name(Name::from_str("amtrelays.example.com.").unwrap()),
        },
    ]
}

// Reads the two AMTRELAY answers of M53 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_amtrelay_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M53[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::AMTRELAY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Amtrelay>(header.marker())
                .expect("failed to read AMTRELAY record data"),
        );
    }

    // the first answer holds an IPv4 relay, the second one a relay name
    assert_eq!(records, m53_amtrelay());
}

// Reads M53 through the records iterator of MessageIterator and checks that it
// returns every AMTRELAY answer as RecordData::Amtrelay.
#[test]
fn test_amtrelay_records_iterator() {
    let mi = MessageIterator::new(&M53[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the AMTRELAY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::AMTRELAY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m53_amtrelay()
        .into_iter()
        .map(RecordData::Amtrelay)
        .collect();
    assert_eq!(rdata, expected);
}

// Reads M53 as a RecordSet, which selects the answers by the type that Amtrelay
// declares, and checks that it holds every AMTRELAY answer.
#[test]
fn test_amtrelay_record_set() {
    // read the AMTRELAY answers of M53 into a RecordSet
    let rrset = RecordSet::<Amtrelay>::from_msg(&M53[..]).expect("failed to read AMTRELAY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m53_amtrelay());
}

// Simulates a malformed first AMTRELAY answer by shrinking its rdata length to
// 5, which cuts the IPv4 address short, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_amtrelay_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M53;
    msg[39..41].copy_from_slice(&[0x00, 0x05]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two HHIT answers of M54, in message order.
fn m54_hhit() -> Vec<Hhit> {
    vec![
        Hhit {
            data: b"\x83\x10\x69000A 0014\x42\x01\x02".to_vec(),
        },
        Hhit {
            data: b"\x83\x11\x69000A 0015\x42\x03\x04".to_vec(),
        },
    ]
}

// Reads the two HHIT answers of M54 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_hhit_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M54[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::HHIT);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Hhit>(header.marker())
                .expect("failed to read HHIT record data"),
        );
    }

    // both answers keep their CBOR octets
    assert_eq!(records, m54_hhit());
}

// Reads M54 through the records iterator of MessageIterator and checks that it
// returns every HHIT answer as RecordData::Hhit.
#[test]
fn test_hhit_records_iterator() {
    let mi = MessageIterator::new(&M54[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the HHIT answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::HHIT);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m54_hhit().into_iter().map(RecordData::Hhit).collect();
    assert_eq!(rdata, expected);
}

// Reads M54 as a RecordSet, which selects the answers by the type that Hhit
// declares, and checks that it holds every HHIT answer.
#[test]
fn test_hhit_record_set() {
    // read the HHIT answers of M54 into a RecordSet
    let rrset = RecordSet::<Hhit>::from_msg(&M54[..]).expect("failed to read HHIT records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m54_hhit());
}

// Simulates a malformed first HHIT answer by shrinking its rdata length to 0,
// which leaves no CBOR encoding, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_hhit_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M54;
    msg[39..41].copy_from_slice(&[0x00, 0x00]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two BRID answers of M55, in message order.
fn m55_brid() -> Vec<Brid> {
    vec![
        Brid {
            data: b"\xa2\x00\x01\x01\x81\x82\x01\x41\x01".to_vec(),
        },
        Brid {
            data: b"\xa2\x00\x02\x01\x81\x82\x04\x41\x02".to_vec(),
        },
    ]
}

// Reads the two BRID answers of M55 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_brid_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M55[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::BRID);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Brid>(header.marker())
                .expect("failed to read BRID record data"),
        );
    }

    // both answers keep their CBOR octets
    assert_eq!(records, m55_brid());
}

// Reads M55 through the records iterator of MessageIterator and checks that it
// returns every BRID answer as RecordData::Brid.
#[test]
fn test_brid_records_iterator() {
    let mi = MessageIterator::new(&M55[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the BRID answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::BRID);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m55_brid().into_iter().map(RecordData::Brid).collect();
    assert_eq!(rdata, expected);
}

// Reads M55 as a RecordSet, which selects the answers by the type that Brid
// declares, and checks that it holds every BRID answer.
#[test]
fn test_brid_record_set() {
    // read the BRID answers of M55 into a RecordSet
    let rrset = RecordSet::<Brid>::from_msg(&M55[..]).expect("failed to read BRID records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m55_brid());
}

// Simulates a malformed first BRID answer by shrinking its rdata length to 0,
// which leaves no CBOR encoding, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_brid_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M55;
    msg[39..41].copy_from_slice(&[0x00, 0x00]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DLV answers of M56, in message order.
fn m56_dlv() -> Vec<Dlv> {
    vec![
        Dlv {
            key_tag: 12345,
            algorithm: DnssecAlgorithm::ED25519,
            digest_type: DsDigestType::from(253),
            digest: vec![1, 2, 3, 4],
        },
        Dlv {
            key_tag: 54321,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            digest_type: DsDigestType::from(253),
            digest: vec![5, 6, 7, 8, 9],
        },
    ]
}

// Reads the two DLV answers of M56 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_dlv_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M56[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DLV);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Dlv>(header.marker())
                .expect("failed to read DLV record data"),
        );
    }

    // both answers keep their key tags, algorithms and digests
    assert_eq!(records, m56_dlv());
}

// Reads M56 through the records iterator of MessageIterator and checks that it
// returns every DLV answer as RecordData::Dlv.
#[test]
fn test_dlv_records_iterator() {
    let mi = MessageIterator::new(&M56[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the DLV answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DLV);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m56_dlv().into_iter().map(RecordData::Dlv).collect();
    assert_eq!(rdata, expected);
}

// Reads M56 as a RecordSet, which selects the answers by the type that Dlv
// declares, and checks that it holds every DLV answer.
#[test]
fn test_dlv_record_set() {
    // read the DLV answers of M56 into a RecordSet
    let rrset = RecordSet::<Dlv>::from_msg(&M56[..]).expect("failed to read DLV records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m56_dlv());
}

// Simulates a malformed first DLV answer by shrinking its rdata length to 4,
// which leaves no digest, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_dlv_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M56;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two EID answers of M57, in message order.
fn m57_eid() -> Vec<Eid> {
    vec![
        Eid {
            endpoint_identifier: vec![0xe3, 0x2c, 0x6f, 0x78, 0x16, 0x3a, 0x93, 0x48],
        },
        Eid {
            endpoint_identifier: vec![1, 2, 3, 4, 5, 6, 7, 8],
        },
    ]
}

// Reads the two EID answers of M57 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_eid_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M57[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::EID);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Eid>(header.marker())
                .expect("failed to read EID record data"),
        );
    }

    // both identifiers keep their octets
    assert_eq!(records, m57_eid());
}

// Reads M57 through the records iterator of MessageIterator and checks that it
// returns every EID answer as RecordData::Eid.
#[test]
fn test_eid_records_iterator() {
    let mi = MessageIterator::new(&M57[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the EID answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::EID);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m57_eid().into_iter().map(RecordData::Eid).collect();
    assert_eq!(rdata, expected);
}

// Reads M57 as a RecordSet, which selects the answers by the type that Eid
// declares, and checks that it holds every EID answer.
#[test]
fn test_eid_record_set() {
    // read the EID answers of M57 into a RecordSet
    let rrset = RecordSet::<Eid>::from_msg(&M57[..]).expect("failed to read EID records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m57_eid());
}

// Simulates a malformed first EID answer by growing its rdata length to 255,
// past the end of the message, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_eid_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M57;
    msg[39..41].copy_from_slice(&[0x00, 0xff]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_BUFFER));
    assert!(records.next().is_none());
}

// The two NIMLOC answers of M58, in message order.
fn m58_nimloc() -> Vec<Nimloc> {
    vec![
        Nimloc {
            locator: vec![0x32, 0x25, 0x1a, 0x03, 0x00, 0x67],
        },
        Nimloc {
            locator: vec![0x75, 0x23, 0x41, 0x59, 0xea, 0xc4, 0x57, 0x80, 0x09, 0x20],
        },
    ]
}

// Reads the two NIMLOC answers of M58 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_nimloc_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M58[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NIMLOC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Nimloc>(header.marker())
                .expect("failed to read NIMLOC record data"),
        );
    }

    // both locators keep their octets
    assert_eq!(records, m58_nimloc());
}

// Reads M58 through the records iterator of MessageIterator and checks that it
// returns every NIMLOC answer as RecordData::Nimloc.
#[test]
fn test_nimloc_records_iterator() {
    let mi = MessageIterator::new(&M58[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the NIMLOC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NIMLOC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m58_nimloc().into_iter().map(RecordData::Nimloc).collect();
    assert_eq!(rdata, expected);
}

// Reads M58 as a RecordSet, which selects the answers by the type that Nimloc
// declares, and checks that it holds every NIMLOC answer.
#[test]
fn test_nimloc_record_set() {
    // read the NIMLOC answers of M58 into a RecordSet
    let rrset = RecordSet::<Nimloc>::from_msg(&M58[..]).expect("failed to read NIMLOC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m58_nimloc());
}

// Simulates a malformed first NIMLOC answer by growing its rdata length to 255,
// past the end of the message, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_nimloc_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M58;
    msg[39..41].copy_from_slice(&[0x00, 0xff]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_BUFFER));
    assert!(records.next().is_none());
}

// The two ATMA answers of M59, in message order.
fn m59_atma() -> Vec<Atma> {
    vec![
        Atma {
            address: AtmaAddress::Aesa(vec![
                0x39, 0x24, 0x6f, 0x00, 0x0e, 0x7c, 0x9c, 0x03, 0x12, 0x00, 0x01, 0x00, 0x01, 0x00,
                0x00, 0x12, 0x34, 0x56, 0x78, 0x00,
            ]),
        },
        Atma {
            address: AtmaAddress::E164(b"3584001234567".to_vec()),
        },
    ]
}

// Reads the two ATMA answers of M59 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_atma_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M59[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::ATMA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Atma>(header.marker())
                .expect("failed to read ATMA record data"),
        );
    }

    // the first answer holds an ATM end system address, the second one an E.164
    // number
    assert_eq!(records, m59_atma());
}

// Reads M59 through the records iterator of MessageIterator and checks that it
// returns every ATMA answer as RecordData::Atma.
#[test]
fn test_atma_records_iterator() {
    let mi = MessageIterator::new(&M59[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the ATMA answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::ATMA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m59_atma().into_iter().map(RecordData::Atma).collect();
    assert_eq!(rdata, expected);
}

// Reads M59 as a RecordSet, which selects the answers by the type that Atma
// declares, and checks that it holds every ATMA answer.
#[test]
fn test_atma_record_set() {
    // read the ATMA answers of M59 into a RecordSet
    let rrset = RecordSet::<Atma>::from_msg(&M59[..]).expect("failed to read ATMA records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m59_atma());
}

// Simulates a malformed first ATMA answer by setting its format to 2, which
// AF-DANS-0152.000 does not define, and checks that the records iterator
// returns the error once and then stops.
#[test]
fn test_atma_records_iterator_malformed() {
    // the format of the first answer is the octet at offset 41
    let mut msg = M59;
    msg[41] = 2;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::BAD_RECORD_DATA));
    assert!(records.next().is_none());
}

// The two SINK answers of M60, in message order.
fn m60_sink() -> Vec<Sink> {
    vec![
        Sink {
            coding: 66,
            subcoding: 1,
            data: b"\x03tag\x05value".to_vec(),
        },
        Sink {
            coding: 64,
            subcoding: 0,
            data: vec![],
        },
    ]
}

// Reads the two SINK answers of M60 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_sink_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M60[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::SINK);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Sink>(header.marker())
                .expect("failed to read SINK record data"),
        );
    }

    // the first answer holds data, the second one none
    assert_eq!(records, m60_sink());
}

// Reads M60 through the records iterator of MessageIterator and checks that it
// returns every SINK answer as RecordData::Sink.
#[test]
fn test_sink_records_iterator() {
    let mi = MessageIterator::new(&M60[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the SINK answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::SINK);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m60_sink().into_iter().map(RecordData::Sink).collect();
    assert_eq!(rdata, expected);
}

// Reads M60 as a RecordSet, which selects the answers by the type that Sink
// declares, and checks that it holds every SINK answer.
#[test]
fn test_sink_record_set() {
    // read the SINK answers of M60 into a RecordSet
    let rrset = RecordSet::<Sink>::from_msg(&M60[..]).expect("failed to read SINK records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m60_sink());
}

// Simulates a malformed first SINK answer by shrinking its rdata length to 1,
// which cuts the subcoding off, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_sink_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M60;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two NINFO answers of M61, in message order.
fn m61_ninfo() -> Vec<Ninfo> {
    vec![
        Ninfo {
            strings: vec![b"closed".to_vec(), b" until 9am".to_vec()],
        },
        Ninfo {
            strings: vec![b"open".to_vec()],
        },
    ]
}

// Reads the two NINFO answers of M61 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_ninfo_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M61[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::NINFO);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Ninfo>(header.marker())
                .expect("failed to read NINFO record data"),
        );
    }

    // the strings of the first answer are kept apart
    assert_eq!(records, m61_ninfo());
}

// Reads M61 through the records iterator of MessageIterator and checks that it
// returns every NINFO answer as RecordData::Ninfo.
#[test]
fn test_ninfo_records_iterator() {
    let mi = MessageIterator::new(&M61[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the NINFO answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::NINFO);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m61_ninfo().into_iter().map(RecordData::Ninfo).collect();
    assert_eq!(rdata, expected);
}

// Reads M61 as a RecordSet, which selects the answers by the type that Ninfo
// declares, and checks that it holds every NINFO answer.
#[test]
fn test_ninfo_record_set() {
    // read the NINFO answers of M61 into a RecordSet
    let rrset = RecordSet::<Ninfo>::from_msg(&M61[..]).expect("failed to read NINFO records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m61_ninfo());
}

// Simulates a malformed first NINFO answer by growing the length of its first
// character-string to 18, one octet past the rdata, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_ninfo_records_iterator_malformed() {
    // the length of the first character-string of the first answer is the octet
    // at offset 41
    let mut msg = M61;
    msg[41] = 18;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two AVC answers of M62, in message order.
fn m62_avc() -> Vec<Avc> {
    vec![
        Avc {
            strings: vec![b"app-name:example".to_vec(), b"|app-class:OAM".to_vec()],
        },
        Avc {
            strings: vec![b"app-class:VO".to_vec()],
        },
    ]
}

// Reads the two AVC answers of M62 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_avc_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M62[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::AVC);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Avc>(header.marker())
                .expect("failed to read AVC record data"),
        );
    }

    // the strings of the first answer are kept apart
    assert_eq!(records, m62_avc());
}

// Reads M62 through the records iterator of MessageIterator and checks that it
// returns every AVC answer as RecordData::Avc.
#[test]
fn test_avc_records_iterator() {
    let mi = MessageIterator::new(&M62[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the AVC answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::AVC);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m62_avc().into_iter().map(RecordData::Avc).collect();
    assert_eq!(rdata, expected);
}

// Reads M62 as a RecordSet, which selects the answers by the type that Avc
// declares, and checks that it holds every AVC answer.
#[test]
fn test_avc_record_set() {
    // read the AVC answers of M62 into a RecordSet
    let rrset = RecordSet::<Avc>::from_msg(&M62[..]).expect("failed to read AVC records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m62_avc());
}

// Simulates a malformed first AVC answer by growing the length of its first
// character-string to 32, one octet past the rdata, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_avc_records_iterator_malformed() {
    // the length of the first character-string of the first answer is the octet
    // at offset 41
    let mut msg = M62;
    msg[41] = 32;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two WALLET answers of M63, in message order.
fn m63_wallet() -> Vec<Wallet> {
    vec![
        Wallet {
            strings: vec![b"BTC".to_vec(), b"bc1qexample".to_vec()],
        },
        Wallet {
            strings: vec![b"ETH".to_vec(), b"0x00000000".to_vec()],
        },
    ]
}

// Reads the two WALLET answers of M63 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_wallet_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M63[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::WALLET);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Wallet>(header.marker())
                .expect("failed to read WALLET record data"),
        );
    }

    // both answers keep their two strings apart
    assert_eq!(records, m63_wallet());
}

// Reads M63 through the records iterator of MessageIterator and checks that it
// returns every WALLET answer as RecordData::Wallet.
#[test]
fn test_wallet_records_iterator() {
    let mi = MessageIterator::new(&M63[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the WALLET answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::WALLET);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m63_wallet().into_iter().map(RecordData::Wallet).collect();
    assert_eq!(rdata, expected);
}

// Reads M63 as a RecordSet, which selects the answers by the type that Wallet
// declares, and checks that it holds every WALLET answer.
#[test]
fn test_wallet_record_set() {
    // read the WALLET answers of M63 into a RecordSet
    let rrset = RecordSet::<Wallet>::from_msg(&M63[..]).expect("failed to read WALLET records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m63_wallet());
}

// Simulates a malformed first WALLET answer by growing the length of its first
// character-string to 16, one octet past the rdata, and checks that the records
// iterator returns the error once and then stops.
#[test]
fn test_wallet_records_iterator_malformed() {
    // the length of the first character-string of the first answer is the octet
    // at offset 41
    let mut msg = M63;
    msg[41] = 16;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two RKEY answers of M64, in message order.
fn m64_rkey() -> Vec<Rkey> {
    vec![
        Rkey {
            flags: 0,
            protocol: 1,
            algorithm: DnssecAlgorithm::ED25519,
            public_key: vec![1, 2, 3, 4],
        },
        Rkey {
            flags: 0,
            protocol: 1,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            public_key: vec![5, 6, 7, 8, 9],
        },
    ]
}

// Reads the two RKEY answers of M64 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_rkey_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M64[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::RKEY);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Rkey>(header.marker())
                .expect("failed to read RKEY record data"),
        );
    }

    // both answers keep their algorithms and keys
    assert_eq!(records, m64_rkey());
}

// Reads M64 through the records iterator of MessageIterator and checks that it
// returns every RKEY answer as RecordData::Rkey.
#[test]
fn test_rkey_records_iterator() {
    let mi = MessageIterator::new(&M64[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the RKEY answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::RKEY);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m64_rkey().into_iter().map(RecordData::Rkey).collect();
    assert_eq!(rdata, expected);
}

// Reads M64 as a RecordSet, which selects the answers by the type that Rkey
// declares, and checks that it holds every RKEY answer.
#[test]
fn test_rkey_record_set() {
    // read the RKEY answers of M64 into a RecordSet
    let rrset = RecordSet::<Rkey>::from_msg(&M64[..]).expect("failed to read RKEY records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m64_rkey());
}

// Simulates a malformed first RKEY answer by shrinking its rdata length to 4,
// which leaves no key, and checks that the records iterator returns the error
// once and then stops.
#[test]
fn test_rkey_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M64;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two TALINK answers of M65, in message order.
fn m65_talink() -> Vec<Talink> {
    vec![
        Talink {
            previous_name: Name::from_str(".").unwrap(),
            next_name: Name::from_str("h2.example.com.").unwrap(),
        },
        Talink {
            previous_name: Name::from_str("h2.example.com.").unwrap(),
            next_name: Name::from_str("h3.example.com.").unwrap(),
        },
    ]
}

// Reads the two TALINK answers of M65 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_talink_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M65[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::TALINK);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Talink>(header.marker())
                .expect("failed to read TALINK record data"),
        );
    }

    // the first answer starts the list, and its compressed name is expanded
    assert_eq!(records, m65_talink());
}

// Reads M65 through the records iterator of MessageIterator and checks that it
// returns every TALINK answer as RecordData::Talink.
#[test]
fn test_talink_records_iterator() {
    let mi = MessageIterator::new(&M65[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the TALINK answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::TALINK);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m65_talink().into_iter().map(RecordData::Talink).collect();
    assert_eq!(rdata, expected);
}

// Reads M65 as a RecordSet, which selects the answers by the type that Talink
// declares, and checks that it holds every TALINK answer.
#[test]
fn test_talink_record_set() {
    // read the TALINK answers of M65 into a RecordSet
    let rrset = RecordSet::<Talink>::from_msg(&M65[..]).expect("failed to read TALINK records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m65_talink());
}

// Simulates a malformed first TALINK answer by shrinking its rdata length to 1,
// which cuts the second name off, and checks that the records iterator returns
// the error once and then stops.
#[test]
fn test_talink_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M65;
    msg[39..41].copy_from_slice(&[0x00, 0x01]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two DOA answers of M66, in message order.
fn m66_doa() -> Vec<Doa> {
    vec![
        Doa {
            enterprise: 0,
            doa_type: 1,
            location: 2,
            media_type: b"text/plain".to_vec(),
            data: b"https://example.com/".to_vec(),
        },
        Doa {
            enterprise: 54321,
            doa_type: 5,
            location: 1,
            media_type: vec![],
            data: vec![1, 2, 3],
        },
    ]
}

// Reads the two DOA answers of M66 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_doa_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M66[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::DOA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Doa>(header.marker())
                .expect("failed to read DOA record data"),
        );
    }

    // the first answer holds a URI, the second one an object without a media type
    assert_eq!(records, m66_doa());
}

// Reads M66 through the records iterator of MessageIterator and checks that it
// returns every DOA answer as RecordData::Doa.
#[test]
fn test_doa_records_iterator() {
    let mi = MessageIterator::new(&M66[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the DOA answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::DOA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m66_doa().into_iter().map(RecordData::Doa).collect();
    assert_eq!(rdata, expected);
}

// Reads M66 as a RecordSet, which selects the answers by the type that Doa
// declares, and checks that it holds every DOA answer.
#[test]
fn test_doa_record_set() {
    // read the DOA answers of M66 into a RecordSet
    let rrset = RecordSet::<Doa>::from_msg(&M66[..]).expect("failed to read DOA records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m66_doa());
}

// Simulates a malformed first DOA answer by growing the length of its media
// type to 41, past the rdata, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_doa_records_iterator_malformed() {
    // the length of the media type of the first answer is the octet at offset 50
    let mut msg = M66;
    msg[50] = 41;

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

// The two TA answers of M67, in message order.
fn m67_ta() -> Vec<Ta> {
    vec![
        Ta {
            key_tag: 12345,
            algorithm: DnssecAlgorithm::ED25519,
            digest_type: DsDigestType::from(253),
            digest: vec![1, 2, 3, 4],
        },
        Ta {
            key_tag: 54321,
            algorithm: DnssecAlgorithm::ECDSAP256SHA256,
            digest_type: DsDigestType::from(253),
            digest: vec![5, 6, 7, 8, 9],
        },
    ]
}

// Reads the two TA answers of M67 with MessageReader, record header
// first and record data second, and checks the fields of each.
#[test]
fn test_ta_records() {
    // skip the header and the question
    let mut mr = MessageReader::new(&M67[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Answer).expect("seek failed");

    let mut records = Vec::new();

    // read every answer, checking its header before its data
    while mr.has_records() {
        let header = mr.record_header().expect("failed to read record header");

        if header.section() != RecordsSection::Answer {
            break;
        }

        assert_eq!(header.name().to_string(), "example.com.");
        assert_eq!(header.rtype(), Type::TA);
        assert_eq!(header.rclass(), Class::IN);
        assert_eq!(header.ttl(), 300);

        records.push(
            mr.record_data::<Ta>(header.marker())
                .expect("failed to read TA record data"),
        );
    }

    // both answers keep their key tags, algorithms and digests
    assert_eq!(records, m67_ta());
}

// Reads M67 through the records iterator of MessageIterator and checks that it
// returns every TA answer as RecordData::Ta.
#[test]
fn test_ta_records_iterator() {
    let mi = MessageIterator::new(&M67[..]).expect("failed to create MessageIterator");

    // collect every record of every section
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();

    // the records are the TA answers for example.com.
    assert_eq!(records.len(), 2);
    for (section, rr) in &records {
        assert_eq!(*section, RecordsSection::Answer);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::TA);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 300);
    }

    // their data is parsed in message order
    let rdata: Vec<_> = records.into_iter().map(|(_, rr)| rr.rdata).collect();
    let expected: Vec<_> = m67_ta().into_iter().map(RecordData::Ta).collect();
    assert_eq!(rdata, expected);
}

// Reads M67 as a RecordSet, which selects the answers by the type that Ta
// declares, and checks that it holds every TA answer.
#[test]
fn test_ta_record_set() {
    // read the TA answers of M67 into a RecordSet
    let rrset = RecordSet::<Ta>::from_msg(&M67[..]).expect("failed to read TA records");

    // the set holds the owner, class and TTL that the answers share, and
    // the data of each answer in message order
    assert_eq!(rrset.name.to_string(), "example.com.");
    assert_eq!(rrset.rclass, Class::IN);
    assert_eq!(rrset.ttl, 300);
    assert_eq!(rrset.rdata, m67_ta());
}

// Simulates a malformed first TA answer by shrinking its rdata length to 4,
// which leaves no digest, and checks that the records iterator returns the
// error once and then stops.
#[test]
fn test_ta_records_iterator_malformed() {
    // the rdata length of the first answer is the big-endian u16 at offset 39
    let mut msg = M67;
    msg[39..41].copy_from_slice(&[0x00, 0x04]);

    let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
    let mut records = mi.records();

    // the first answer fails, and no record is read after it
    assert!(matches!(records.next(), Some(Err(e)) if e.kind() == kind::END_OF_WINDOW));
    assert!(records.next().is_none());
}

#[test]
fn test_seek_additional() {
    let mut mr = MessageReader::new(&M0[..]).expect("failed to create MessageReder");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Additional)
        .expect("seek(Additional) failed");

    assert_eq!(mr.records_count(), 12);

    let record_header = mr.record_header().unwrap();
    assert_eq!(record_header.name.to_string(), "dns0.bbc.co.uk.");
    let a_record = mr.record_data::<A>(record_header.marker()).unwrap();
    assert_eq!(a_record.address, Ipv4Addr::from_str("198.51.44.9").unwrap());
}

#[test]
fn test_any_byte_in_names_iterator() {
    // RFC 2317 delegates a reverse zone to a name with a '/' in a label;
    // the records iterator reads the CNAME into that zone and its PTR record
    let mi = MessageIterator::new(&M5[..]).expect("failed to create MessageIterator");
    let records: Vec<_> = mi
        .records()
        .map(|r| r.expect("failed to read record"))
        .collect();
    assert_eq!(records.len(), 2);

    // the CNAME points into the delegated zone
    let (_, cname) = &records[0];
    assert_eq!(cname.name.to_string(), "5.2.0.192.in-addr.arpa.");
    match &cname.rdata {
        RecordData::Cname(c) => assert_eq!(c.cname.to_string(), "5.0/26.2.0.192.in-addr.arpa."),
        rd => panic!("unexpected record data {rd:?}"),
    }

    // the PTR record is owned by the name with the '/'
    let (_, ptr) = &records[1];
    assert_eq!(ptr.name.to_string(), "5.0/26.2.0.192.in-addr.arpa.");
    match &ptr.rdata {
        RecordData::Ptr(p) => assert_eq!(p.ptrdname.to_string(), "host.example.com."),
        rd => panic!("unexpected record data {rd:?}"),
    }
}

#[test]
fn test_any_byte_in_names_message_reader() {
    // MessageReader reads and skips names with a '/' in a label
    let mut mr = MessageReader::new(&M5[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read header");
    mr.skip_questions().expect("failed to skip questions");

    // read the CNAME record
    let header = mr.record_header().expect("failed to read CNAME header");
    let cname = mr
        .record_data::<Cname>(header.marker())
        .expect("failed to read CNAME data");
    assert_eq!(cname.cname.to_string(), "5.0/26.2.0.192.in-addr.arpa.");

    // skip the PTR record, reading its owner name by reference
    let header_ref = mr.record_header_ref().expect("failed to read PTR header");
    assert_eq!(header_ref.rtype(), Type::PTR);
    mr.skip_record_data(header_ref.marker())
        .expect("failed to skip PTR data");
    assert!(!mr.has_records());
}

#[test]
fn test_name_ref_at() {
    // name_ref_at returns a name that fills the record data exactly, and
    // fails on data lengths that are one byte short of the name or one byte
    // longer than it, as in malformed CNAME records

    // read the marker of the CNAME record, whose data is a label and a pointer
    let mut mr = MessageReader::new(&M5[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read header");
    mr.skip_questions().expect("failed to skip questions");
    let mut marker = mr
        .record_header_ref()
        .expect("failed to read CNAME header")
        .marker()
        .clone();

    // the data length of 9 fits the name
    let name = mr.name_ref_at(&marker).expect("failed to read the name");
    assert_eq!(
        Name::try_from(name).unwrap().to_string(),
        "5.0/26.2.0.192.in-addr.arpa."
    );

    // a data length of 8 ends inside the pointer
    marker.rdlen = 8;
    assert!(matches!(
        mr.name_ref_at(&marker),
        Err(e) if e.kind() == kind::END_OF_WINDOW
    ));

    // a data length of 10 takes the first byte of the next record as well
    marker.rdlen = 10;
    assert!(matches!(
        mr.name_ref_at(&marker),
        Err(e) if e.kind() == kind::CURSOR_WINDOW
    ));
}

#[test]
fn test_any_byte_in_names_record_set() {
    // RecordSet follows the CNAME into the delegated zone and returns its PTR record
    let rrset = RecordSet::<Ptr>::from_msg(&M5[..]).expect("failed to read PTR records");
    assert_eq!(rrset.name.to_string(), "5.0/26.2.0.192.in-addr.arpa.");
    assert_eq!(rrset.rdata.len(), 1);
    assert_eq!(rrset.rdata[0].ptrdname.to_string(), "host.example.com.");
}

// One A record with empty data, which starts at offset 41
#[rustfmt::skip]
const M_EMPTY_A: [u8; 41] = [
    // Header (id=0x1234, qdcount=1, ancount=1)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // 0
    // Question: example.com. A IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // 12
    0x00, 0x00, 0x01, 0x00, 0x01,                                           // 24
    // Answer header: ptr->12, type=1, class=1, ttl=300, rdlen=0
    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x00, // 29
];

#[test]
fn test_marker_of_another_message() {
    // take the marker of a record whose data starts at offset 41
    let mut mr = MessageReader::new(&M_EMPTY_A[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read header");
    mr.skip_questions().expect("failed to skip questions");
    let marker = mr
        .record_header_ref()
        .expect("failed to read record header")
        .marker()
        .clone();

    // use it with a reader of a message that ends at offset 12, before the data
    let short = MessageReader::new(&M_EMPTY_A[..12]).expect("failed to create MessageReader");

    // the empty data is read from the end of the short message
    assert_eq!(short.record_data_bytes_at(&marker).unwrap(), b"");

    // an address needs four bytes that the short message does not have
    assert!(matches!(
        short.record_data_at::<A>(&marker),
        Err(e) if e.kind() == kind::END_OF_WINDOW
    ));

    // a name needs at least one byte, which the empty data does not have
    assert!(matches!(
        short.name_ref_at(&marker),
        Err(e) if e.kind() == kind::END_OF_WINDOW
    ));
}

// ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4660
// ;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 1
//
// ;; OPT PSEUDOSECTION:
// ; EDNS: version: 0, flags: do; udp: 1232
// ; COOKIE: 0102030405060708
// ; NSID: 6e 73 2d 31 ("ns-1")
#[rustfmt::skip]
const M_OPT: [u8; 60] = [
    // Header (id=0x1234, qdcount=1, arcount=1)
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // |.4..........| 0
    // Question: example.com. A IN
    0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, // |.example.com| 12
    0x00, 0x00, 0x01, 0x00, 0x01,                                           // |.....|        24
    // OPT header: root, type=41, udp payload size=1232, ttl=0x00008000 (DO), rdlen=20
    0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x14,       // |..)........|  29
    // OPT RDATA: COOKIE with an 8-octet client cookie, NSID "ns-1"
    0x00, 0x0a, 0x00, 0x08, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // |............| 40
    0x00, 0x03, 0x00, 0x04, 0x6e, 0x73, 0x2d, 0x31,                         // |....ns-1|     52
];

// Walks the records of M_OPT, followed by an A record, with the UDP payload
// size of the OPT record set to each value that is also a defined class, and
// to 1232, which is not. The records iterator skips the OPT record in every
// case, rather than fail on the class, and reads the A record after it.
#[test]
fn test_records_iterator_skips_opt() {
    let sizes = Class::VALUES.iter().map(|c| c.value()).chain([1232]);
    for size in sizes {
        // set the UDP payload size, which takes the place of the class
        let mut msg = M_OPT.to_vec();
        msg[32..34].copy_from_slice(&size.to_be_bytes());

        // append example.com. 60 IN A 192.0.2.1 and count it in ARCOUNT
        msg[11] = 2;
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 1,
        ]);

        // the iterator yields the A record alone
        let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
        let records: Vec<_> = mi.records().collect();
        assert_eq!(records.len(), 1, "size {size}: {records:?}");
        let (section, rr) = records[0].as_ref().expect("failed to read the A record");
        assert_eq!(*section, RecordsSection::Additional);
        assert_eq!(rr.name.to_string(), "example.com.");
        assert_eq!(rr.rtype, Type::A);
        assert_eq!(rr.rclass, Class::IN);
        assert_eq!(rr.ttl, 60);
        assert_eq!(
            rr.rdata,
            RecordData::A(A {
                address: Ipv4Addr::new(192, 0, 2, 1)
            })
        );
    }
}

// Walks a message that holds a record of each defined question or meta type,
// NXNAME, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA and ANY, in each defined class,
// followed by an A record.
// The records iterator skips the record of the question or meta type, rather
// than fail on its type, and reads the A record after it.
#[test]
fn test_records_iterator_skips_meta_types() {
    for rtype in [
        Type::NXNAME,
        Type::TKEY,
        Type::TSIG,
        Type::IXFR,
        Type::AXFR,
        Type::MAILB,
        Type::MAILA,
        Type::ANY,
    ] {
        for rclass in Class::VALUES {
            // keep the header and the question of M_OPT, with two additional
            // records counted in ARCOUNT
            let mut msg = M_OPT[..29].to_vec();
            msg[11] = 2;

            // append example.com. 60 <rclass> <rtype> with two octets of data
            msg.extend_from_slice(&[0xc0, 0x0c]);
            msg.extend_from_slice(&rtype.value().to_be_bytes());
            msg.extend_from_slice(&rclass.value().to_be_bytes());
            msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xab, 0xcd]);

            // append example.com. 60 IN A 192.0.2.1
            msg.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 192, 0, 2, 1]);

            // the iterator yields the A record alone
            let mi = MessageIterator::new(&msg[..]).expect("failed to create MessageIterator");
            let records: Vec<_> = mi.records().collect();
            assert_eq!(records.len(), 1, "{rtype} {rclass}: {records:?}");
            let (section, rr) = records[0].as_ref().expect("failed to read the A record");
            assert_eq!(*section, RecordsSection::Additional);
            assert_eq!(rr.name.to_string(), "example.com.");
            assert_eq!(rr.rtype, Type::A);
            assert_eq!(rr.rclass, Class::IN);
            assert_eq!(rr.ttl, 60);
            assert_eq!(
                rr.rdata,
                RecordData::A(A {
                    address: Ipv4Addr::new(192, 0, 2, 1)
                })
            );
        }
    }
}

// Reads the EDNS options of the OPT record of M_OPT by its marker, then the
// OPT record itself, which the options leave in place.
#[test]
fn test_edns_options_at() {
    // move to the OPT record, the only additional record
    let mut mr = MessageReader::new(&M_OPT[..]).expect("failed to create MessageReader");
    mr.header().expect("failed to read the header");
    mr.seek(RecordsSection::Additional)
        .expect("seek(Additional) failed");
    let marker = mr
        .record_marker()
        .expect("failed to read the record marker");
    assert_eq!(marker.rtype, Type::OPT);

    // its options, in record order
    let options: Vec<_> = mr
        .edns_options_at(&marker)
        .expect("failed to read the record data")
        .map(|o| o.expect("failed to read EDNS option"))
        .collect();
    assert_eq!(
        options,
        vec![
            EdnsOption {
                code: EdnsOptionCode::COOKIE,
                data: b"\x01\x02\x03\x04\x05\x06\x07\x08",
            },
            EdnsOption {
                code: EdnsOptionCode::NSID,
                data: b"ns-1",
            },
        ]
    );

    // the OPT record reads as before
    let opt = mr
        .opt_record(&marker)
        .expect("failed to read the OPT record");
    assert_eq!(opt.udp_payload_size(), 1232);
    assert!(opt.dnssec_ok());
    assert!(!mr.has_records());
}
