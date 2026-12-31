# rsdns - DNS Client Library

**rsdns** is a Rust library for interacting with DNS servers.

Its main goal is to query the Domain Name System and return the results in easily
consumable Rust types.

*rsdns* strives to be simple and fast. To be simple *rsdns* keeps a minimal API.
To be fast *rsdns* aims to allow DNS message parsing with minimal overhead.

There are crates which implement asynchronous DNS clients, but are built for a single
async runtime. This somewhat blocks usage of such client in an application built around
another runtime. *rsdns* closes this gap and genuinely supports two different async
runtimes. Moreover, *rsdns* has an independent synchronous client as well.

[![crates.io][crates-badge]][crates-url]
[![docs.rs][docs-badge]][docs-url]

[crates-badge]: https://img.shields.io/crates/v/rsdns.svg
[crates-url]: https://crates.io/crates/rsdns
[docs-badge]: https://img.shields.io/docsrs/rsdns
[docs-url]: https://docs.rs/rsdns/latest/rsdns

## Notable Features

* Minimal API
* Asynchronous DNS clients for `tokio` and `smol`
* Blocking client implemented with `std::net`
* Sockets can be bound to network interfaces by name (available on operating
  systems with `SO_BINDTODEVICE` support)
* Minimal set of dependencies

## ch4

*rsdns* comes with a small command-line tool [ch4](https://github.com/r-bk/ch4).
*ch4* uses *rsdns* to query the Domain Name System,
and shows the results in a zone-file format.
It can be used as a simple substitute for [dig](https://en.wikipedia.org/wiki/Dig_(command)),
especially on platforms where *dig* is not originally supported.

## Supported RFCs

* [RFC 1034] - following a chain of `CNAME` records in a response
* [RFC 1035] - the foundation of DNS protocol: `A`, `NS`, `TXT`, `CNAME`, `SOA`, `MX`, `PTR` etc.
* [RFC 1183] - `AFSDB`, `RP`, `X25`, `ISDN` and `RT`
* [RFC 1348] - `NSAP-PTR`
* [RFC 1706] - `NSAP`
* [RFC 1712] - `GPOS`
* [RFC 1876] - `LOC`
* [RFC 2163] - `PX`
* [RFC 2181] - RRSet definition, the lowest TTL of an RRSet and any byte in domain name labels
* [RFC 2230] - `KX`
* [RFC 2535] - `KEY`, `SIG` and `NXT`
* [RFC 2782] - `SRV`
* [RFC 2874] - `A6`
* [RFC 3123] - `APL`
* [RFC 3225] - the DO flag of the OPT record
* [RFC 3403] - `NAPTR`
* [RFC 3445] - the flags of `KEY`
* [RFC 3596] - `AAAA`
* [RFC 3597] - unknown types and classes: `TYPEnnn`, `CLASSnnn` and raw record data
* [RFC 4025] - `IPSECKEY`
* [RFC 4034] - `DNSKEY`, `RRSIG`, `NSEC` and `DS`
* [RFC 4035] - the AD and CD header flags
* [RFC 4255] - `SSHFP`
* [RFC 4343] - case-insensitive domain names
* [RFC 4398] - `CERT`
* [RFC 4431] - `DLV`
* [RFC 4701] - `DHCID`
* [RFC 5155] - `NSEC3` and `NSEC3PARAM`
* [RFC 6672] - `DNAME`
* [RFC 6698] - `TLSA`
* [RFC 6742] - `NID`, `L32`, `L64` and `LP`
* [RFC 6891] - EDNS0: the OPT record and its options
* [RFC 7043] - `EUI48` and `EUI64`
* [RFC 7208] - `SPF`, the record type 99 that this RFC discontinued
* [RFC 7314] - the EDNS EXPIRE option
* [RFC 7344] - `CDS` and `CDNSKEY`
* [RFC 7477] - `CSYNC`
* [RFC 7553] - `URI`
* [RFC 7766] - DNS Transport over TCP: the message length field, matching a reply to its query,
  and TCP after a truncated UDP reply; one query per connection
* [RFC 7828] - the edns-tcp-keepalive option
* [RFC 7871] - the edns-client-subnet option
* [RFC 7873] - the COOKIE option, and DNS cookies in the clients
* [RFC 7901] - the CHAIN option
* [RFC 7929] - `OPENPGPKEY`
* [RFC 8005] - `HIP`
* [RFC 8162] - `SMIMEA`
* [RFC 8659] - `CAA`
* [RFC 8764] - the LLQ option
* [RFC 8777] - `AMTRELAY`
* [RFC 8914] - the Extended DNS Error option
* [RFC 8976] - `ZONEMD`
* [RFC 9018] - the client cookie: 64 random bits, new after a change of the client address
* [RFC 9460] - `SVCB` and `HTTPS`
* [RFC 9567] - the Report-Channel option
* [RFC 9606] - `RESINFO`
* [RFC 9660] - the ZONEVERSION option
* [RFC 9664] - the Update Lease option
* [RFC 9824] - the CO flag of the OPT record
* [RFC 9859] - `DSYNC`
* [RFC 9886] - `HHIT` and `BRID`
* [RFC 10029] - the MQTYPE-Response option

[RFC 1034]: https://www.rfc-editor.org/rfc/rfc1034.html
[RFC 1035]: https://www.rfc-editor.org/rfc/rfc1035.html
[RFC 1183]: https://www.rfc-editor.org/rfc/rfc1183.html
[RFC 1348]: https://www.rfc-editor.org/rfc/rfc1348.html
[RFC 1706]: https://www.rfc-editor.org/rfc/rfc1706.html
[RFC 1712]: https://www.rfc-editor.org/rfc/rfc1712.html
[RFC 1876]: https://www.rfc-editor.org/rfc/rfc1876.html
[RFC 2163]: https://www.rfc-editor.org/rfc/rfc2163.html
[RFC 2181]: https://www.rfc-editor.org/rfc/rfc2181.html
[RFC 2230]: https://www.rfc-editor.org/rfc/rfc2230.html
[RFC 2535]: https://www.rfc-editor.org/rfc/rfc2535.html
[RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782.html
[RFC 2874]: https://www.rfc-editor.org/rfc/rfc2874.html
[RFC 3123]: https://www.rfc-editor.org/rfc/rfc3123.html
[RFC 3225]: https://www.rfc-editor.org/rfc/rfc3225.html
[RFC 3403]: https://www.rfc-editor.org/rfc/rfc3403.html
[RFC 3445]: https://www.rfc-editor.org/rfc/rfc3445.html
[RFC 3596]: https://www.rfc-editor.org/rfc/rfc3596.html
[RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html
[RFC 4025]: https://www.rfc-editor.org/rfc/rfc4025.html
[RFC 4034]: https://www.rfc-editor.org/rfc/rfc4034.html
[RFC 4035]: https://www.rfc-editor.org/rfc/rfc4035.html
[RFC 4255]: https://www.rfc-editor.org/rfc/rfc4255.html
[RFC 4343]: https://www.rfc-editor.org/rfc/rfc4343.html
[RFC 4398]: https://www.rfc-editor.org/rfc/rfc4398.html
[RFC 4431]: https://www.rfc-editor.org/rfc/rfc4431.html
[RFC 4701]: https://www.rfc-editor.org/rfc/rfc4701.html
[RFC 5155]: https://www.rfc-editor.org/rfc/rfc5155.html
[RFC 6672]: https://www.rfc-editor.org/rfc/rfc6672.html
[RFC 6698]: https://www.rfc-editor.org/rfc/rfc6698.html
[RFC 6742]: https://www.rfc-editor.org/rfc/rfc6742.html
[RFC 6891]: https://www.rfc-editor.org/rfc/rfc6891.html
[RFC 7043]: https://www.rfc-editor.org/rfc/rfc7043.html
[RFC 7208]: https://www.rfc-editor.org/rfc/rfc7208.html
[RFC 7314]: https://www.rfc-editor.org/rfc/rfc7314.html
[RFC 7344]: https://www.rfc-editor.org/rfc/rfc7344.html
[RFC 7477]: https://www.rfc-editor.org/rfc/rfc7477.html
[RFC 7553]: https://www.rfc-editor.org/rfc/rfc7553.html
[RFC 7766]: https://www.rfc-editor.org/rfc/rfc7766.html
[RFC 7828]: https://www.rfc-editor.org/rfc/rfc7828.html
[RFC 7871]: https://www.rfc-editor.org/rfc/rfc7871.html
[RFC 7873]: https://www.rfc-editor.org/rfc/rfc7873.html
[RFC 7901]: https://www.rfc-editor.org/rfc/rfc7901.html
[RFC 7929]: https://www.rfc-editor.org/rfc/rfc7929.html
[RFC 8005]: https://www.rfc-editor.org/rfc/rfc8005.html
[RFC 8162]: https://www.rfc-editor.org/rfc/rfc8162.html
[RFC 8659]: https://www.rfc-editor.org/rfc/rfc8659.html
[RFC 8764]: https://www.rfc-editor.org/rfc/rfc8764.html
[RFC 8777]: https://www.rfc-editor.org/rfc/rfc8777.html
[RFC 8914]: https://www.rfc-editor.org/rfc/rfc8914.html
[RFC 8976]: https://www.rfc-editor.org/rfc/rfc8976.html
[RFC 9018]: https://www.rfc-editor.org/rfc/rfc9018.html
[RFC 9460]: https://www.rfc-editor.org/rfc/rfc9460.html
[RFC 9567]: https://www.rfc-editor.org/rfc/rfc9567.html
[RFC 9606]: https://www.rfc-editor.org/rfc/rfc9606.html
[RFC 9660]: https://www.rfc-editor.org/rfc/rfc9660.html
[RFC 9664]: https://www.rfc-editor.org/rfc/rfc9664.html
[RFC 9824]: https://www.rfc-editor.org/rfc/rfc9824.html
[RFC 9859]: https://www.rfc-editor.org/rfc/rfc9859.html
[RFC 9886]: https://www.rfc-editor.org/rfc/rfc9886.html
[RFC 10029]: https://www.rfc-editor.org/rfc/rfc10029.html

## Supported Record Types Without an RFC

These record types have no RFC; *rsdns* reads them as the documents that IANA cites define them.

* [draft-ietf-nimrod-dns-01] - `EID` and `NIMLOC`
* [AF-DANS-0152.000] - `ATMA`
* [draft-eastlake-kitchen-sink-02] - `SINK`
* [NINFO template] - `NINFO`
* [RKEY template] - `RKEY`
* [TALINK template] - `TALINK`
* [AVC template] - `AVC`
* [draft-durand-doa-over-dns-02] - `DOA`
* [WALLET template] - `WALLET`
* [Deploying DNSSEC Without a Signed Root] - `TA`

[draft-ietf-nimrod-dns-01]: http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt
[AF-DANS-0152.000]: https://www.broadband-forum.org/download/af-dans-0152.000.pdf
[draft-eastlake-kitchen-sink-02]: https://datatracker.ietf.org/doc/html/draft-eastlake-kitchen-sink-02
[NINFO template]: https://www.iana.org/assignments/dns-parameters/NINFO/ninfo-completed-template
[RKEY template]: https://www.iana.org/assignments/dns-parameters/RKEY/rkey-completed-template
[TALINK template]: https://www.iana.org/assignments/dns-parameters/TALINK/talink-completed-template
[AVC template]: https://www.iana.org/assignments/dns-parameters/AVC/avc-completed-template
[draft-durand-doa-over-dns-02]: https://datatracker.ietf.org/doc/html/draft-durand-doa-over-dns-02
[WALLET template]: https://www.iana.org/assignments/dns-parameters/WALLET/wallet-completed-template
[Deploying DNSSEC Without a Signed Root]: http://www.watson.org/~weiler/INI1999-19.pdf

## Changelog

The changelog is maintained in [CHANGELOG.md](CHANGELOG.md)

## License

Licensed under either of

* Apache License, Version 2.0
  ([LICENSE-APACHE](LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
* MIT license
  ([LICENSE-MIT](LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
