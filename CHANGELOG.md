<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.35.0] - 2027-01-01

### Added

- `ExtendedDnsErrorCode` constants name every code of the IANA registry,
  those that no RFC defines included, such as `SYNTHESIZED` and
  `RATE_LIMITED`, and `name()` returns their names.

### Changed

- A client with DNS cookies treats a reply that it cannot read as far as its
  COOKIE option, such as one whose EDNS options end past its `OPT` record, as
  a reply without a COOKIE option, but keeps sending cookies after it. Until
  now the client dropped such a reply: the query timed out over UDP and failed
  with `UNEXPECTED_RESPONSE` over TCP. A reply whose COOKIE option runs past
  the `OPT` record is still dropped.

## [0.34.0] - 2027-01-01

### Added

- `EdnsOption::data_as()` reads the data of an EDNS option as a type of the
  `records::options` module. `ExtendedDnsError` holds the info code and the
  extra text of an Extended DNS Error option [RFC 8914 section 2]. Reading one
  fails with the new `BAD_OPTION_DATA` error kind when the text is not UTF-8.
  `ExtendedDnsErrorCode` constants name the codes that an RFC assigns, and
  `name()` returns the name that the IANA registry gives them.
- `LongLivedQuery`, `UpdateLease`, `ClientSubnet`, `Expire`, `Cookie`,
  `TcpKeepalive`, `Chain`, `ReportChannel`, `ZoneVersion` and `MqtypeResponse`
  hold the data of the LLQ [RFC 8764 section 3.2], Update Lease
  [RFC 9664 section 4], edns-client-subnet [RFC 7871 section 6], EDNS EXPIRE
  [RFC 7314 section 3], COOKIE [RFC 7873 section 4], edns-tcp-keepalive
  [RFC 7828 section 3.1], CHAIN [RFC 7901 section 4], Report-Channel
  [RFC 9567 section 5], ZONEVERSION [RFC 9660 section 2.1] and MQTYPE-Response
  [RFC 10029 section 3.1] options. Reading one fails with `BAD_OPTION_DATA` on a
  field that its RFC rules out, such as a server cookie of other than 8 to 32
  octets or a compressed agent domain. Data that ends before or after its
  fields fails with `END_OF_WINDOW` or `CURSOR_WINDOW`, and a name over 255
  octets with `NAME_TOO_LONG`. An EXPIRE, edns-tcp-keepalive or ZONEVERSION
  option that a query sends is empty and has no data to read: reading it fails
  with `END_OF_WINDOW`.
- `ClientConfig::set_edns_options()` sets the EDNS options that every query
  carries, such as NSID or a client subnet [RFC 6891 section 6.1.2], and
  `ClientSubnet::query_data()` builds the data of a client subnet for a query.
  Creating a client fails with the new `EDNS_OPTION_WITHOUT_EDNS` error kind
  when it has options and EDNS is off, with the new `EDNS_OPTIONS_TOO_LONG`
  when the options do not fit in a query for the longest name, and with the new
  `EDNS_KEEPALIVE_WITHOUT_TCP` when it has the edns-tcp-keepalive option and a
  protocol strategy other than TCP.
- `ClientConfig::set_dns_cookies()` turns on DNS cookies [RFC 7873 section 5]:
  a client sends a COOKIE option in its queries, drops a reply whose cookie is
  forged, goes on over TCP when a reply over UDP lacks the cookie once the
  server has sent one, and sends a query again when the server answers
  `BADCOOKIE`. When TCP is forbidden, a reply over UDP without the cookie is
  dropped, and the query goes again over UDP without the server cookie once
  the query timeout passes. A server without cookies gets no COOKIE option
  for five minutes. Creating a client with cookies fails with
  `EDNS_OPTION_WITHOUT_EDNS` when EDNS is off, and with the new
  `COOKIE_OPTION_WITH_DNS_COOKIES` when its EDNS options hold a COOKIE option.
- `RCode` constants name every response code that an RFC assigns, such as
  `BADCOOKIE`, `YXDOMAIN` and `NOTAUTH`.

### Changed

- `RCode` names the codes 6 to 11 and 17 to 23. It prints their names rather
  than `RCODE<n>`, `name()` returns them rather than `None`, `from_name()` and
  `from_str()` accept them and `BADSIG`, and `is_defined()` returns true for
  them.

[RFC 6891 section 6.1.2]: https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.2
[RFC 7314 section 3]: https://www.rfc-editor.org/rfc/rfc7314.html#section-3
[RFC 7828 section 3.1]: https://www.rfc-editor.org/rfc/rfc7828.html#section-3.1
[RFC 7871 section 6]: https://www.rfc-editor.org/rfc/rfc7871.html#section-6
[RFC 7873 section 4]: https://www.rfc-editor.org/rfc/rfc7873.html#section-4
[RFC 7873 section 5]: https://www.rfc-editor.org/rfc/rfc7873.html#section-5
[RFC 7901 section 4]: https://www.rfc-editor.org/rfc/rfc7901.html#section-4
[RFC 8764 section 3.2]: https://www.rfc-editor.org/rfc/rfc8764.html#section-3.2
[RFC 8914 section 2]: https://www.rfc-editor.org/rfc/rfc8914.html#section-2
[RFC 9567 section 5]: https://www.rfc-editor.org/rfc/rfc9567.html#section-5
[RFC 9660 section 2.1]: https://www.rfc-editor.org/rfc/rfc9660.html#section-2.1
[RFC 9664 section 4]: https://www.rfc-editor.org/rfc/rfc9664.html#section-4
[RFC 10029 section 3.1]: https://www.rfc-editor.org/rfc/rfc10029.html#section-3.1

## [0.33.0] - 2026-12-31

### Changed

- `Txt`, `Spf`, `Ninfo` and `Avc` keep the character-strings of a record apart
  in `strings`, as `Wallet` does. `strings` replaces the `text` field, and
  `text()` returns the character-strings concatenated, as `text` held them.
  Records whose text is split into other character-strings are no longer equal,
  and records sort string by string.
- the records iterator, `RecordSet::from_msg`, `MessageReader::record_data` and
  `MessageReader::record_data_at` fail on a `TXT`, `SPF`, `NINFO` or `AVC`
  record without a character-string with the `END_OF_WINDOW` error kind, as
  RFC 1035 asks for one or more. Until now such a record read as empty text,
  the same as a record of one empty string.
- the records iterator, `RecordSet::from_msg`, `MessageReader::record_data` and
  `MessageReader::record_data_at` fail on a `DS`, `CDS`, `DLV` or `TA` record
  whose digest has another length than the one that the RFC of its digest type
  fixes, such as a SHA-256 digest of other than 32 octets, with the
  `BAD_RECORD_DATA` error kind. Until now they read a digest of any length of at
  least one octet.
- the records iterator, `RecordSet::from_msg`, `MessageReader::record_data` and
  `MessageReader::record_data_at` fail on an `SSHFP` record without a
  fingerprint with the `END_OF_WINDOW` error kind, and on one whose fingerprint
  has another length than the hash that its fingerprint type names, 20 octets
  for SHA-1 and 32 for SHA-256, with the `BAD_RECORD_DATA` error kind. Until now
  they read a fingerprint of any length, none included.

## [0.32.0] - 2026-12-30

### Added

- `Class::NONE`, the class 254 of an update.
- `Type::is_read_in`, which tells whether the data of a type in a class has
  the format that rsdns reads for the type.
- implement `X25`, `ISDN` and `RT` record support [RFC 1183 section 3]. The
  records iterator returns these records, which it skipped until now, and fails
  on a malformed one, such as an `RT` record without its intermediate host.
- implement `NSAP-PTR` record support [RFC 1348]. The records iterator returns
  `NSAP-PTR` records, which it skipped until now, and fails on a malformed one,
  such as an `NSAP-PTR` record whose name is cut short.
- implement `SIG` record support [RFC 2535 section 4.1], with the format of
  `RRSIG`. The records iterator returns `SIG` records, which it skipped until
  now, and fails on a malformed one, such as a `SIG` record without a
  signature. It still skips the `SIG` records of class `ANY`, the class that
  RFC 2931 asks of a `SIG(0)` record, as the records of every meta class.
- implement `NXT` record support [RFC 2535 section 5]. The records iterator
  returns `NXT` records, which it skipped until now, and fails on a malformed
  one. A type bit map that RFC 2535 does not allow, such as one with bit 0
  set, fails with the `BAD_RECORD_DATA` error kind.
- implement `A6` record support [RFC 2874], in class `IN` alone. The records
  iterator returns `A6` records of class `IN`, which it skipped until now, and
  fails on a malformed one. A prefix length above 128 fails with the
  `BAD_RECORD_DATA` error kind.
- implement `AMTRELAY` record support [RFC 8777]. The records iterator returns
  `AMTRELAY` records, which it skipped until now, and fails on a malformed one,
  such as an `AMTRELAY` record whose IPv4 relay is cut short.
  `Amtrelay::relay` is an `AmtrelayRelay`, which holds no relay, an IPv4 or an
  IPv6 address, a domain name, or the octets of a relay type that RFC 8777
  does not define.
- implement `HHIT` and `BRID` record support [RFC 9886]. The records iterator
  returns these records, which it skipped until now, and fails on one without
  data. Their data is the CBOR encoding, which rsdns does not decode.
- implement `DLV` record support [RFC 4431], with the format of `DS`. The
  records iterator returns `DLV` records, which it skipped until now, and fails
  on a malformed one, such as a `DLV` record without a digest.
- implement record support for eleven types that no RFC defines, from the
  documents that IANA cites: `EID` and `NIMLOC` [draft-ietf-nimrod-dns-01],
  `ATMA` [AF-DANS-0152.000], `SINK` [draft-eastlake-kitchen-sink-02], `NINFO`
  [NINFO template], `RKEY` [RKEY template], `TALINK` [TALINK template], `AVC`
  [AVC template], `DOA` [draft-durand-doa-over-dns-02], `WALLET` [WALLET
  template] and `TA` [Deploying DNSSEC Without a Signed Root]. The records
  iterator returns these records, which it skipped until now, and fails on a
  malformed one, such as an `RKEY` record without a key. It reads `EID`,
  `NIMLOC` and `ATMA` in class `IN` alone, the class that their documents give
  them. An `ATMA` record of a format other than 0 and 1 fails with the
  `BAD_RECORD_DATA` error kind.
- `Wallet::strings` keeps the strings of a `WALLET` record apart, the currency
  and the address, while `Ninfo::text` and `Avc::text` concatenate them as
  `Txt::text` does.

### Changed

- `Type` displays the `X25`, `ISDN`, `RT`, `NSAP-PTR`, `SIG`, `NXT`, `A6`,
  `AMTRELAY`, `HHIT`, `BRID` and `DLV` types by name, such as `SIG` instead of
  `TYPE24`, parses these names, and `Type::is_defined()` returns `true` for
  them.
- `Type` displays the `EID`, `NIMLOC`, `ATMA`, `SINK`, `NINFO`, `RKEY`,
  `TALINK`, `AVC`, `DOA`, `WALLET` and `TA` types by name, such as `SINK`
  instead of `TYPE40`, parses these names, and `Type::is_defined()` returns
  `true` for them.
- `Type` displays the types 100 to 103, which IANA reserves, by name: `UINFO`,
  `UID`, `GID` and `UNSPEC`. It parses these names, and `Type::is_defined()`
  returns `true` for them. The records iterator skips records of these types,
  as before.
- the records iterator skips the records of the types that their RFCs define
  in class `IN` alone when they come in another class: `A`, `AAAA`, `APL`,
  `DHCID`, `HTTPS`, `KX`, `NSAP`, `PX`, `SRV`, `SVCB` and `WKS`. Until now it
  read them in any class as in class `IN`. `RecordSet::from_msg` and
  `query_rrset` fail on these types in another class with the
  `UNSUPPORTED_CLASS` error kind.
- the records iterator skips the records of the meta classes `ANY` and `NONE`,
  which mark the prerequisites and the deletions of an update. Until now it read
  the records of class `ANY`, and failed on those without data of a type that
  needs data, such as `A`.
- `Class` displays class 254 as `NONE` instead of `CLASS254`, and parses
  `NONE`. `Class::is_defined()` returns `true` for it.
- `Class` displays class 2 as `CLASS2` instead of `CS`, and no longer parses
  `CS`: RFC 6895 leaves class 2 available for assignment.
  `Class::is_defined()` returns `false` for it, and the records iterator skips
  the records of class 2, as those of every class without a name.

### Removed

- (breaking) remove `Class::CS`.

[RFC 1183 section 3]: https://www.rfc-editor.org/rfc/rfc1183.html#section-3
[RFC 1348]: https://www.rfc-editor.org/rfc/rfc1348.html
[RFC 2535 section 4.1]: https://www.rfc-editor.org/rfc/rfc2535.html#section-4.1
[RFC 2535 section 5]: https://www.rfc-editor.org/rfc/rfc2535.html#section-5
[RFC 2874]: https://www.rfc-editor.org/rfc/rfc2874.html#section-3.1
[RFC 4431]: https://www.rfc-editor.org/rfc/rfc4431.html#section-2
[RFC 8777]: https://www.rfc-editor.org/rfc/rfc8777.html#section-4
[RFC 9886]: https://www.rfc-editor.org/rfc/rfc9886.html#section-5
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

## [0.31.0] - 2026-12-30

### Added

- implement `RP` record support [RFC 1183 section 2.2]. The records iterator
  returns `RP` records, which it skipped until now, and fails on a malformed
  one, such as an `RP` record without its second name.
- implement `LOC` record support [RFC 1876]. The records iterator returns
  `LOC` records, which it skipped until now, and fails on a malformed one,
  such as a `LOC` record with a latitude beyond 90 degrees. A `LOC` record of
  a version other than 0 fails with the `BAD_RECORD_DATA` error kind.
- implement `CERT` record support [RFC 4398]. The records iterator returns
  `CERT` records, which it skipped until now, and fails on a malformed one,
  such as a `CERT` record without a certificate. `Cert::cert_type` is a
  `CertType`, whose `name()` returns the mnemonic of the type, such as `PGP`.
- implement `DNAME` record support [RFC 6672]. The records iterator returns
  `DNAME` records, which it skipped until now, and fails on a malformed one,
  such as a `DNAME` record without a target.
- implement `IPSECKEY` record support [RFC 4025]. The records iterator
  returns `IPSECKEY` records, which it skipped until now, and fails on a
  malformed one, such as an `IPSECKEY` record whose gateway is cut short.
  `Ipseckey::gateway` is an `IpseckeyGateway`, which holds no gateway, an
  IPv4 or an IPv6 address, or a domain name. A gateway type that RFC 4025
  does not define fails with the `BAD_RECORD_DATA` error kind.
- implement `DHCID` record support [RFC 4701]. The records iterator returns
  `DHCID` records, which it skipped until now, and fails on a malformed one,
  a `DHCID` record without data.
- implement `SMIMEA` record support [RFC 8162]. The records iterator returns
  `SMIMEA` records, which it skipped until now, and fails on a malformed one,
  such as an `SMIMEA` record without association data.
- implement `OPENPGPKEY` record support [RFC 7929]. The records iterator
  returns `OPENPGPKEY` records, which it skipped until now, and fails on a
  malformed one, an `OPENPGPKEY` record without a key.
- implement `URI` record support [RFC 7553]. The records iterator returns
  `URI` records, which it skipped until now, and fails on a malformed one,
  such as a `URI` record without a target.
- implement `AFSDB` record support [RFC 1183 section 1]. The records iterator
  returns `AFSDB` records, which it skipped until now, and fails on a malformed
  one, such as an `AFSDB` record without a hostname.
- implement `NSAP` record support [RFC 1706]. The records iterator returns
  `NSAP` records, which it skipped until now, and fails on a malformed one, an
  `NSAP` record without an address.
- implement `KEY` record support [RFC 2535 section 3.1]. The records iterator
  returns `KEY` records, which it skipped until now, and fails on a malformed
  one, such as a `KEY` record without a key whose flags do not say that it holds
  none. `Key::flags` is a `KeyFlags`, which names the zone key flag.
- implement `PX` record support [RFC 2163]. The records iterator returns `PX`
  records, which it skipped until now, and fails on a malformed one, such as a
  `PX` record without its X.400 part.
- implement `GPOS` record support [RFC 1712]. The records iterator returns
  `GPOS` records, which it skipped until now, and fails on a malformed one, such
  as a `GPOS` record without its altitude.
- implement `KX` record support [RFC 2230]. The records iterator returns `KX`
  records, which it skipped until now, and fails on a malformed one, such as a
  `KX` record without an exchanger.
- implement `APL` record support [RFC 3123]. The records iterator returns `APL`
  records, which it skipped until now, and fails on a malformed one, such as an
  `APL` record with an IPv4 prefix longer than 32 bits. `AplItem::address` is an
  `AplAddress`, which holds an IPv4 or an IPv6 address, or the octets of an
  address of another family.
- implement `CSYNC` record support [RFC 7477]. The records iterator returns
  `CSYNC` records, which it skipped until now, and fails on a malformed one,
  such as a `CSYNC` record without its flags. `Csync::flags` is a `CsyncFlags`,
  which names the immediate and soaminimum flags.
- implement `ZONEMD` record support [RFC 8976]. The records iterator returns
  `ZONEMD` records, which it skipped until now, and fails on a malformed one,
  such as a `ZONEMD` record whose SHA-384 digest is shorter than 48 octets.
  `Zonemd::scheme` and `Zonemd::hash_algorithm` are a `ZonemdScheme` and a
  `ZonemdHashAlgorithm`, whose `name()` returns the mnemonic of the value, such
  as `SHA384`.
- implement `HIP` record support [RFC 8005]. The records iterator returns `HIP`
  records, which it skipped until now, and fails on a malformed one, such as a
  `HIP` record without a key.
- implement `DSYNC` record support [RFC 9859]. The records iterator returns
  `DSYNC` records, which it skipped until now, and fails on a malformed one,
  such as a `DSYNC` record without its target. `Dsync::scheme` is a
  `DsyncScheme`, whose `name()` returns the mnemonic of the scheme, such as
  `NOTIFY`.
- implement `NID` record support [RFC 6742 section 2.1]. The records iterator
  returns `NID` records, which it skipped until now, and fails on a malformed
  one, such as an `NID` record whose node identifier is cut short.
- implement `L32` record support [RFC 6742 section 2.2]. The records iterator
  returns `L32` records, which it skipped until now, and fails on a malformed
  one, such as an `L32` record whose locator is cut short.
- implement `L64` record support [RFC 6742 section 2.3]. The records iterator
  returns `L64` records, which it skipped until now, and fails on a malformed
  one, such as an `L64` record whose locator is cut short.
- implement `LP` record support [RFC 6742 section 2.4]. The records iterator
  returns `LP` records, which it skipped until now, and fails on a malformed
  one, such as an `LP` record without its name.
- implement `EUI48` record support [RFC 7043 section 3]. The records iterator
  returns `EUI48` records, which it skipped until now, and fails on a malformed
  one, such as an `EUI48` record whose address is cut short.
- implement `EUI64` record support [RFC 7043 section 4]. The records iterator
  returns `EUI64` records, which it skipped until now, and fails on a malformed
  one, such as an `EUI64` record whose address is cut short.
- implement `RESINFO` record support [RFC 9606]. The records iterator returns
  `RESINFO` records, which it skipped until now, and fails on a malformed one,
  such as a `RESINFO` record without strings. `Resinfo::pairs` holds a key and
  an optional value for each string, and `Resinfo::pair()` looks a key up as RFC
  6763 asks.

### Changed

- (breaking) `RecordData::Naptr` holds a `Naptr` rather than a `Box<Naptr>`, as
  every other variant holds its record type: write `RecordData::Naptr(naptr)`
  rather than `RecordData::Naptr(Box::new(naptr))`.
- `Type` displays the `RP`, `LOC`, `CERT`, `DNAME`, `IPSECKEY`, `DHCID`,
  `SMIMEA`, `OPENPGPKEY`, `URI`, `AFSDB`, `NSAP`, `KEY`, `PX`, `GPOS`, `KX`,
  `APL`, `CSYNC`, `ZONEMD`, `HIP`, `DSYNC`, `NID`, `L32`, `L64`, `LP`, `EUI48`,
  `EUI64` and `RESINFO` types by name, such as `RP` instead of `TYPE17`, parses
  these names, and `Type::is_defined()` returns `true` for them.
- `Type` displays the meta types `NXNAME`, `TKEY`, `TSIG` and `IXFR` by name,
  such as `NXNAME` instead of `TYPE128`, parses these names, and
  `Type::is_defined()` returns `true` for them. The records iterator skips
  records of these types, as before.

[RFC 1183 section 1]: https://www.rfc-editor.org/rfc/rfc1183.html#section-1
[RFC 1183 section 2.2]: https://www.rfc-editor.org/rfc/rfc1183.html#section-2.2
[RFC 1706]: https://www.rfc-editor.org/rfc/rfc1706.html#section-5
[RFC 1712]: https://www.rfc-editor.org/rfc/rfc1712.html#section-3
[RFC 1876]: https://www.rfc-editor.org/rfc/rfc1876.html#section-2
[RFC 2163]: https://www.rfc-editor.org/rfc/rfc2163.html#section-4
[RFC 2230]: https://www.rfc-editor.org/rfc/rfc2230.html#section-3.1
[RFC 2535 section 3.1]: https://www.rfc-editor.org/rfc/rfc2535.html#section-3.1
[RFC 3123]: https://www.rfc-editor.org/rfc/rfc3123.html#section-4
[RFC 4025]: https://www.rfc-editor.org/rfc/rfc4025.html#section-2
[RFC 4398]: https://www.rfc-editor.org/rfc/rfc4398.html#section-2
[RFC 4701]: https://www.rfc-editor.org/rfc/rfc4701.html#section-3
[RFC 6672]: https://www.rfc-editor.org/rfc/rfc6672.html#section-2.1
[RFC 6742 section 2.1]: https://www.rfc-editor.org/rfc/rfc6742.html#section-2.1
[RFC 6742 section 2.2]: https://www.rfc-editor.org/rfc/rfc6742.html#section-2.2
[RFC 6742 section 2.3]: https://www.rfc-editor.org/rfc/rfc6742.html#section-2.3
[RFC 6742 section 2.4]: https://www.rfc-editor.org/rfc/rfc6742.html#section-2.4
[RFC 7043 section 3]: https://www.rfc-editor.org/rfc/rfc7043.html#section-3
[RFC 7043 section 4]: https://www.rfc-editor.org/rfc/rfc7043.html#section-4
[RFC 7477]: https://www.rfc-editor.org/rfc/rfc7477.html#section-2.1.1
[RFC 7553]: https://www.rfc-editor.org/rfc/rfc7553.html#section-4
[RFC 7929]: https://www.rfc-editor.org/rfc/rfc7929.html#section-2
[RFC 8005]: https://www.rfc-editor.org/rfc/rfc8005.html#section-5
[RFC 8162]: https://www.rfc-editor.org/rfc/rfc8162.html#section-2
[RFC 8976]: https://www.rfc-editor.org/rfc/rfc8976.html#section-2
[RFC 9606]: https://www.rfc-editor.org/rfc/rfc9606.html#section-4
[RFC 9859]: https://www.rfc-editor.org/rfc/rfc9859.html#section-2.1

## [0.30.1] - 2026-12-27

### Fixed

- a client takes a UDP response without a question that reports `FORMERR` or
  `NOTIMP`, such as the one systemd-resolved sends to an `RRSIG` query, rather
  than wait until the query times out. `query_raw` returns it, and
  `query_rrset` fails with `kind::FORMERR` or `kind::NOTIMP`.
- `RecordSet::from_msg`, and so `query_rrset` of the clients, fails with the
  kind of the error, such as `kind::FORMERR`, on a response without a question
  that reports one. Until now it failed with `kind::BAD_QUESTIONS_COUNT`.

## [0.30.0] - 2026-12-27

### Added

- implement `DNSKEY` record support [RFC 4034 section 2]. The records iterator
  returns `DNSKEY` records, which it skipped until now, and fails on a malformed
  one, such as a `DNSKEY` record without a public key. `Dnskey::flags` is a
  `DnskeyFlags`, whose `zone_key()`, `revoke()` and `secure_entry_point()`
  return the flags of the record.
- implement `RRSIG` record support [RFC 4034 section 3]. The records iterator
  returns `RRSIG` records, which it skipped until now, and fails on a malformed
  one, such as an `RRSIG` record without a signature.
- implement `NSEC` record support [RFC 4034 section 4]. The records iterator
  returns `NSEC` records, which it skipped until now, and fails on a malformed
  one, such as an `NSEC` record without types. `Nsec::types` lists the types of
  its Type Bit Maps field. A bitmap with windows out of order, a bitmap length
  outside 1 to 32 or a trailing zero octet fails with the `BAD_RECORD_DATA`
  error kind.
- implement `NSEC3` and `NSEC3PARAM` record support [RFC 5155]. The records
  iterator returns `NSEC3` and `NSEC3PARAM` records, which it skipped until
  now, and fails on a malformed one, such as an `NSEC3` record with an empty
  next hashed owner name. `Nsec3::flags` is an `Nsec3Flags`, whose `opt_out()`
  returns the Opt-Out flag, and `Nsec3param::flags` is an `Nsec3paramFlags`.
- implement `CDS` and `CDNSKEY` record support [RFC 7344]. The records iterator
  returns `CDS` and `CDNSKEY` records, which it skipped until now, and fails on
  a malformed one, as on a malformed `DS` or `DNSKEY` record.
  `Cdnskey::flags` is a `DnskeyFlags`, as `Dnskey::flags` is.
- `ClientConfig::set_dnssec_ok()` and `ClientConfig::set_compact_answers_ok()`
  set the DO and CO flags in the queries of the clients, which set neither by
  default. The DO flag asks a server to add the DNSSEC records that
  authenticate its answer [RFC 3225], such as the `RRSIG` records of the
  answer, as in `ClientConfig::new().set_dnssec_ok(true)`. A server with
  compact denial of existence then answers a name that does not exist with
  `NOERROR` rather than `NXDOMAIN`, so that `query_rrset()` fails with
  `NO_ANSWER`, unless the CO flag asks it for `NXDOMAIN` [RFC 9824]. A client
  with either flag and `EDns::Off` fails to be created with the
  `EDNS_FLAG_WITHOUT_EDNS` error kind. `Opt::compact_answers_ok()` returns the
  CO flag of a response.

### Changed

- (breaking) `Caa::flags` is a `CaaFlags` rather than a `u8`, and
  `Caa::issuer_critical()` moves to `CaaFlags::issuer_critical()`: write
  `caa.flags.issuer_critical()`. `CaaFlags::value()` returns the flags octet,
  and `CaaFlags::ISSUER_CRITICAL` names its flag, as in
  `caa.flags.contains(CaaFlags::ISSUER_CRITICAL)`.
- `Type` displays the `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`, `CDS`
  and `CDNSKEY` types by name, such as `DNSKEY` instead of `TYPE48`, parses
  these names, and `Type::is_defined()` returns `true` for them.

[RFC 3225]: https://www.rfc-editor.org/rfc/rfc3225.html#section-3
[RFC 4034 section 2]: https://www.rfc-editor.org/rfc/rfc4034.html#section-2
[RFC 4034 section 3]: https://www.rfc-editor.org/rfc/rfc4034.html#section-3
[RFC 4034 section 4]: https://www.rfc-editor.org/rfc/rfc4034.html#section-4
[RFC 5155]: https://www.rfc-editor.org/rfc/rfc5155.html
[RFC 7344]: https://www.rfc-editor.org/rfc/rfc7344.html#section-3
[RFC 9824]: https://www.rfc-editor.org/rfc/rfc9824.html#section-5.1

## [0.29.0] - 2026-12-27

### Added

- `Flags::authentic_data()` and `Flags::checking_disabled()` return the AD and
  CD flags of the message header [RFC 4035].
- `Caa::issuer_critical()` returns the Issuer Critical flag, and
  `Caa::has_tag()` compares the tag ignoring ASCII case [RFC 8659]. The
  `Caa::TAG_ISSUE`, `Caa::TAG_ISSUEWILD`, `Caa::TAG_IODEF` and
  `Caa::TAG_ISSUEMAIL` constants hold the tags that an RFC defines, as in
  `caa.has_tag(Caa::TAG_ISSUE)`.
- `MessageReader::edns_options_at()` iterates over the EDNS options of an `OPT`
  record [RFC 6891 section 6.1.2], with `EdnsOptionCode` constants for the
  option codes.
- `ClientConfig::set_authentic_data()` and
  `ClientConfig::set_checking_disabled()` set the AD and CD flags in the queries
  of the clients, which set neither by default. Set the AD flag to receive it
  from a validating resolver [RFC 6840] in the response of `query_raw()`, as in
  `ClientConfig::new().set_authentic_data(true)`.
- implement `DS` record support [RFC 4034 section 5]. The records iterator
  returns `DS` records, which it skipped until now, and fails on a malformed
  one, such as a `DS` record without a digest.
- implement `SSHFP` record support [RFC 4255]. The records iterator returns
  `SSHFP` records, which it skipped until now, and fails on a malformed one.
- implement `TLSA` record support [RFC 6698]. The records iterator returns
  `TLSA` records, which it skipped until now, and fails on a malformed one, such
  as a `TLSA` record without certificate association data.
- implement `NAPTR` record support [RFC 3403]. The records iterator returns
  `NAPTR` records, which it skipped until now, and fails on a malformed one.
- implement `SVCB` and `HTTPS` record support [RFC 9460]. The records iterator
  returns `SVCB` and `HTTPS` records, which it skipped until now, and fails on a
  malformed one. A record whose parameters are out of order, contradict each
  other, or hold a value that does not have the format of its key, fails with
  the new `BAD_RECORD_DATA` error kind. The URI Template of `dohpath` is not
  checked.
- `EdnsOptionCode::name()` returns the name that the IANA registry gives an
  option code with a constant, as in
  `EdnsOptionCode::COOKIE.name() == Some("COOKIE")`.

### Changed

- (breaking) `Type::name()`, `Class::name()`, `OpCode::name()` and
  `RCode::name()` return `Option<&'static str>`, `None` for a value with no
  named constant, instead of a string such as `"__UNKNOWN_TYPE__"`. This
  change leaves their `Display` output as it was.
- `Type` displays the `DS`, `SSHFP`, `TLSA`, `NAPTR`, `SVCB` and `HTTPS` types
  by name, such as `DS` instead of `TYPE43`, parses these names, and
  `Type::is_defined()` returns `true` for them.

### Fixed

- `MessageIterator::records()` skips the OPT record whatever its UDP
  payload size. Until now it failed with `UNEXPECTED_TYPE` when the payload
  size was 1, 2, 3, 4 or 255.
- `MessageIterator::records()` skips a record of the question types AXFR,
  MAILB, MAILA and ANY. Until now it failed with `UNEXPECTED_TYPE` on such a
  record of class IN, CS, CH, HS or ANY.

[RFC 3403]: https://www.rfc-editor.org/rfc/rfc3403.html
[RFC 4034 section 5]: https://www.rfc-editor.org/rfc/rfc4034.html#section-5
[RFC 4035]: https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2
[RFC 4255]: https://www.rfc-editor.org/rfc/rfc4255.html
[RFC 6698]: https://www.rfc-editor.org/rfc/rfc6698.html
[RFC 6840]: https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8
[RFC 6891 section 6.1.2]: https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.2
[RFC 8659]: https://www.rfc-editor.org/rfc/rfc8659.html#section-4.1
[RFC 9460]: https://www.rfc-editor.org/rfc/rfc9460.html

## [0.28.0] - 2026-12-26

### Changed

- upgrade to `tighterror v0.1.3`.
- (breaking) `MessageReader::name_ref_at` returns a `Result`, which fails
  when the name does not fill the data of the record exactly.
- (breaking) creating a client fails with `kind::QUERY_TIMEOUT_TOO_SHORT`
  when `query_timeout` is shorter than 1 ms and the protocol strategy sends
  queries over UDP. Until now a timeout that ended before the query was sent,
  such as zero, failed every UDP query of the std client with an I/O error,
  and made the smol client resend the query without end.
- (breaking) `RecordData` is `#[non_exhaustive]`: a `match` on it needs a
  `_` arm, and the record types added later do not break it.

### Fixed

- `RecordSet::from_msg`, and so `query_rrset` of the clients, fails on a
  CNAME record of the chain it follows whose data is shorter or longer than
  its name. Until now short data had the name read from the bytes after it,
  e.g. from the next record, and the extra bytes of long data were ignored.
- the std client resends a UDP query whose timeout ends while a datagram for
  another query arrives, e.g. a late answer to an earlier query, rather than
  failing it with an I/O error.
- a client fails with `kind::UNEXPECTED_RESPONSE` when a TCP response does
  not answer the query: its ID or its question differs, it is a query, it
  has more than one question, or it cannot be read that far. `query_raw`
  still returns a response without a question. Until now `query_raw`
  returned such a response, and `query_rrset` failed with another kind or
  returned the records of the name in its question.
- a client skips a UDP datagram that has the ID and the question of its
  query but is a query itself, e.g. the query sent back, and waits for the
  answer.

## [0.27.0] - 2026-12-25

### Changed

- remove the `cfg-if` dependency of the `net-tokio` feature
- (breaking) bump the MSRV to `1.95` (required by `tighterror`).
- (breaking) `Error` holds an error kind of two bytes, generated by
  [tighterror](https://docs.rs/tighterror), instead of an enum of 24 bytes.
  Compare the kind with a constant of `errors::kind` instead of matching a
  variant, e.g. `e.kind() == kind::QUERY_TIMEOUT`. The kinds are grouped in
  categories, e.g. `e.category() == category::MESSAGE`.
- (breaking) an error keeps no value: its text no longer shows the length,
  offset, type or class that caused it. `Error::BadParam` becomes a kind per
  parameter with the same text, e.g. `kind::NO_NAMESERVERS`.
- (breaking) an I/O error becomes the kind of its `std::io::ErrorKind`, e.g.
  `kind::CONNECTION_REFUSED`, and shows its text, e.g. "connection refused",
  instead of "io error". The OS error code and message are not kept, so an
  error that std does not categorize shows only "other error", as
  `kind::OTHER`. With `socket2`, such an error from binding to an interface,
  e.g. to one that does not exist, becomes `kind::BIND_DEVICE_FAILED`
  instead.
- (breaking) a response with an error code fails with a kind per code, e.g.
  `kind::NXDOMAIN`, with the same text as before. A code with no name fails
  with `kind::BAD_RESPONSE_CODE`.
- (breaking) `Name::from_str` and `Name::try_from(&str)` return `NameError`,
  which keeps the invalid byte or the length in its text, and converts into
  `Error` with `?`.
- (breaking) `from_name` and `from_str` of `Class`, `Type`, `OpCode` and
  `RCode` return `Error`, e.g. with `kind::UNKNOWN_TYPE_NAME`.
- remove the `thiserror` dependency.
- add the `tighterror` dependency and the `tighterror-build` build
  dependency. A build compiles more crates than before, e.g. `kdl`, `regex`
  and `tempfile`.

### Removed

- (breaking) remove `ClassFromStrError`, `UnknownClassName`,
  `TypeFromStrError`, `UnknownTypeName`, `OpCodeFromStrError`,
  `UnknownOpCodeName`, `RCodeFromStrError` and `UnknownRCodeName`.
- (breaking) remove `Error::UnknownType`, `Error::UnknownClass`,
  `Error::UnknownOpCode`, `Error::UnknownRCode`, `Error::UnsupportedType` and
  `Error::InternalError`, which nothing returned.

## [0.26.0] - 2026-12-22

### Added

- `Name::is_root()` tells whether a name is the root `.`.

### Removed

- (breaking) remove `InlineName` and the `DName` trait. Use `Name`, the only
  owned domain name type. `RecordHeader` and `MessageReader::record_header()`
  no longer take a type argument.
- (breaking) remove `Error::CursorAlreadyInWindow` and
  `Error::CursorNotInWindow`, which nothing returns any more.

### Changed

- (breaking) `Name` holds the name in wire format and no longer stores its text.
  `as_str()`, `len()`, `is_empty()`, `new()`, `clear()`, `set_root()` and
  `AsRef<str>` are removed: use `to_string()` or `text_len()` for the text, and
  `as_wire()` or `labels()` for the bytes. The default name is the root `.`.
- the owner names of records and the names of questions are `Name`. A name of
  up to 22 bytes in wire format is stored inline, a longer one allocates.
  Reading records through `MessageReader::record_header_ref()` still does not
  allocate.
- (breaking) names sort in the canonical DNS name order [RFC 4034]: by labels,
  starting from the rightmost one. This also changes the order of records,
  questions and record sets.
- replace the `zyn` build dependency with `quote`, and upgrade to `syn v3`,
  `prettyplease v0.3` and `thiserror v2.0.19`. `rsdns` no longer depends on
  `syn v2`.
- require `tokio v1.7` or later for the `net-tokio` feature.

### Fixed

- accept any byte in a domain name label [RFC 2181]. Messages with a name such
  as `0/26.2.0.192.in-addr.arpa.` [RFC 2317] no longer fail to parse. Names are
  printed with special characters escaped as *dig* does, e.g. `a\.b.example.`
  or `\000.example.`, and parsing a name accepts the same escapes. A query name
  may now start or end with `-`.

  A name read from a message or parsed from text is no longer limited to
  letters, digits, `-` and `_`. It may hold characters such as `/`, `'`, `<`
  or `*`, which are printed as they are, so code that puts a name into a path,
  a shell command, HTML or SQL must escape it. `Name::from_str()` no longer
  checks that a text is a host name.
- reject a name longer than 255 bytes in wire format, the limit of [RFC 1035].
  A name of 256 bytes was accepted before. `Error::DomainNameTooLong` holds the
  length in wire format.
- `MessageReader::record_data_at()`, `record_data_bytes_at()` and
  `name_ref_at()` no longer have undefined behaviour when given a
  `RecordMarker` of another, longer message.
- remove undefined behaviour from the buffer handling of the clients.

[RFC 1035]: https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4
[RFC 2181]: https://www.rfc-editor.org/rfc/rfc2181.html#section-11
[RFC 2317]: https://www.rfc-editor.org/rfc/rfc2317.html
[RFC 4034]: https://www.rfc-editor.org/rfc/rfc4034.html#section-6.1

## [0.25.0] - 2026-12-21

### Added

- implement `CAA` record support [RFC 6844].
- implement `SPF` record support [RFC 7208]. RFC 7208 discontinued this record
  type: SPF policies are published as `TXT` records.

[RFC 6844]: https://www.rfc-editor.org/rfc/rfc6844.html
[RFC 7208]: https://www.rfc-editor.org/rfc/rfc7208.html

## [0.24.1] - 2026-12-20

### Changed

- depend on `rand` and `cfg-if` only through the `net-*` features. Using
  *rsdns* for message parsing alone no longer compiles them.

## [0.24.0] - 2026-12-20

### Removed

- (breaking) remove the `async-std` client, since `async-std` is discontinued.
  Switch to the `smol` client, which has the same API: enable the `net-smol`
  feature instead of `net-async-std`, and use `clients::smol` instead of
  `clients::async_std`.

## [0.23.0] - 2026-04-25

### Added

- implement `SRV` record support [RFC 2782].

[RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782.html

## [0.22.0] - 2026-04-22

### Changed

- replace the `tera` build dependency with `zyn`. The templates under
  `templates/` are now real Rust modules rather than Jinja2-style text files,
  which makes them editor-friendly and type-checked.
- drop the `rustfmt` post-processing step in the build script in favor of
  `prettyplease`, which formats the generated code directly.
- upgrade to `rand v0.10`.
- bump the MSRV to `1.88` (required by `zyn`).

## [0.21.0] - 2026-02-06

### Changed

- upgrade deps to `socket2 v0.6.0`

### Fixed

- (breaking) remove `PartialEq/PartialOrd` implementations on underlying builtin types
  of `OpCode` and `RCode` (<https://github.com/r-bk/rsdns/issues/24>).

## [0.20.0] - 2025-05-16

### Changed

- move to rust 2024 edition
- bump the MSRV to `v1.85.0`
- upgrade to `thiserror v2`
- upgrade to `rand v0.9.x`

## [0.19.0] - 2024-08-30

### Fixed

- update clients' implementation to not use `RefCell`, to make them `Send`.
  Now async clients can be used in async blocks that spawn tasks, e.g.,
  `tokio::spawn`.

  This change closes [#5](https://github.com/r-bk/rsdns/issues/5).
  Thanks @sophacles for reporting this issue.

## [0.18.0] - 2024-07-12

### Changed

- do not require `rustfmt` in the build script. Make the code formatting step
  a best-effort. This allows building `rsdns` on toolchains without
  `rustfmt` installed.

## [0.17.0] - 2024-01-19

This is a small but breaking change that cleans up dependencies and features.

### Changed

- bump the MSRV to `rustc 1.70.0`
- upgrade to `smol v2`
- cleanup crate features; optional dependencies `tokio`, `async-std`, `smol`
  and `smol-timeout` are not crate features anymore. They were never meant
  to be used as features. Now cargo provides a means to be explicit about
  which optional dependency is also a feature, and which is not.

## [0.16.0] - 2023-10-21

This is a refactoring release which removes some duplication in `rsdns` types.
For example, till now `rsdns` had two types for RCLASS - `constants::Class` and
`message::ClassValue`. This release removes such duplication by introducing a
new non-enum type `records::Class`.

### Added

- `Class`, `Type`, `RCode`, and `OpCode` have an implementation of `FromStr`
which also recognizes generic values as specified by [RFC 3597 section 5] for
unknown classes and types

[RFC 3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5

### Changed

- the MSRV is `1.65` now
- add new type `records::Class` to replace `constants::Class` and `message::ClassValue`
- add new type `records::Type` to replace `constants::Type` and `message::TypeValue`
- add new type `message::OpCode` to replace `constants::OpCode` and `message::OpCodeValue`
- add new type `message::RCode` to replace `constants::RCode` and `message::RCodeValue`
- move `constants::RecordsSection` into `message` module
- fix `clippy` issues in test code
- fix `clippy::redundant_as_str` warning

## [0.15.0] - 2023-04-08

This is a small maintenance release with updated dependencies and MSRV.

### Changed

- the MSRV is `1.63` now
- upgrade to `tera v1.18.1`
- upgrade to `socket v0.5.1`

## [0.14.0] - 2022-12-23

This is a maintenance release with small clippy fixes and updated MSRV.

### Changed

- the MSRV is `1.60` now
- upgraded the build dependencies to `tera v0.17.1`

### Fixed

- `clippy::needless-borrow` warning
- `clippy::bool_to_int_with_if` warning
- `clippy::uninlined_format_args` warning

## [0.13.2] - 2022-12-23 [YANKED]

This is a maintenance release with small clippy fixes and updated MSRV.

### Changed

- the MSRV is `1.60` now

### Fixed

- `clippy::needless-borrow` warning
- `clippy::bool_to_int_with_if` warning
- `clippy::uninlined_format_args` warning

## [0.13.1] - 2022-07-30

### Changed

- upgrade the `tera` requirement to `v1.16.0`, enable default features of `tera` and
  do not use tilde requirement strategy. This is to allow more flexibility when upgrading
  `tera` in consumer crates.

## [0.13.0] - 2022-04-28

### Changed

- add support for the underscore character `_` in domain names.
  Now domains like `_sub._example.com` are not rejected. The underscore character,
  despite not being allowed by RFC 1035, is very common in domain names. It is forbidden in hostnames,
  but DNS is not built for hostnames only. This change is made as a first step towards full support
  of [RFC 2181 section 11].

[RFC 2181 section 11]: https://www.rfc-editor.org/rfc/rfc2181#section-11

## [0.12.1] - 2022-04-16

This is a small maintenance release that fixes clippy issues to allow clean
build of *rsdns* with the latest `beta` toolchain.

## Fixed

- fix `clippy::ptr-arg` error
- fix `clippy::await_holding_refcell_ref` warning

## [0.12.0] - 2022-01-14

This is a small maintenance release, to allow building *rsdns* with the latest
`nightly` toolchain.

### Fixed

- fix `clippy::single_char_pattern` warning
- fix `clippy::return-self-not-must-use` warning. This change may affect compilation
  of a user-crate, thus *rsdns* bumps the minor version in this release.

## [0.11.1] - 2021-11-20

### Fixed

- fix compilation warnings when compiled without `net-*` features

## [0.11.0] - 2021-11-19

### Added

- implement EDNS0 support [RFC 2671], [RFC 6891].
  From now on DNS responses longer than 512 bytes can be received over UDP.

### Changed

- enable EDNS in default `ClientConfig` with parameters `version: 0` and `udp_payload_size: 1232`.

### Deleted

- remove `Error::NoNameservers` and `Error::NoBuffer` in favor of the generic `Error::BadParam`.

[RFC 2671]: https://www.rfc-editor.org/rfc/rfc2671.html
[RFC 6891]: https://www.rfc-editor.org/rfc/rfc6891.html

## [0.10.0] - 2021-11-13

### Changed

- upgrade to `tera v0.15.0`, as `v0.13.0` and `v0.14.0` were yanked

## [0.9.0] - 2021-11-12

### Fixed

- fixed a bug in encoding of the root DNS zone `.`

  Previously, an attempt to query the root zone failed because the `.` query name was considered invalid.

### Changed

- clients allocate the incoming message buffer once (in constructor) instead of on every call to `query_rrset`

### Added

- add `ClientConfig::buffer_size` configuration option. It controls the size of the internal buffer allocated
  by clients.

## [0.8.0] - 2021-10-22

This release completes the two-step transition from `RecordsReader` to the new
`MessageReader`. Additionally, this release makes the transition to `Rust 2021`.

### Added

- `MessageReader` is the new and recommended primitive for parsing messages.
  It is very customizable and fast.

### Changed

- `Error::MessageWithoutQuestion` was replaced with `Error::BadQuestionsCount`
- following the transition to `Rust 2021` the minimum supported rust version was raised to `1.56`
  (`MSRV 1.56`)

### Removed

- `RecordsReader` was removed in favor of the new `MessageReader`
- `MessageIterator::question_ref`, `MessageIterator::records_reader` and
  `MessageIterator::records_reader_for` were removed

## [0.7.0] - 2021-10-14

This is a very small release done in preparation for changing the `MessageReader`
API in a future release. Specifically, current `RecordsReader` is going to become,
after some modifications, the future `MessageReader`.

To reduce the impact on user applications, this release renames `MessageReader` to
`MessageIterator`. `MessageIterator` will continue with the iterator-based approach
for reading message parts, i.e. `MessageIterator::questions` and `MessageIterator::records`.
However, in a following release, `MessageIterator::records_reader` and
`MessageIterator::records_reader_for` methods will be removed in favor of using
the revamped `MessageReader`.

### Changed

- refactor `MessageReader` to stop using `RefCell` for section offsets.
- rename `MessageReader` to `MessageIterator` in preparation for transforming
  `RecordsReader` into a full-fledged message reader

## [0.6.0] - 2021-10-01

### Added

- add `NameRef` - for efficient comparison of encoded domain names
- add `RecordsReader` - a flexible and more efficient reader of resource records

### Changed

- implement the `Debug` trait on `MessageReader`
- make all public methods of `MessageReader` to be `inline`
- reimplement `RecordSet::from_msg` with `RecordsReader`.
  Benchmarks show the new implementation is `~35%` faster.

## [0.5.0] - 2021-09-10

### Changed

- define *rsdns* as *DNS Client* instead of *DNS Stub Resolver*.
  The term *Resolver* may be confused with a system-resolver (e.g. `systemd-resolved`),
  which *rsdns* is not. A more accurate definition for *rsdns* is *DNS Client*.
  A fully featured Resolver can be build above *rsdns*.
- rename the `resolvers` module to `clients`
- rename `resolvers::ResolverConfig` to `clients::ClientConfig`
- rename `resolvers::*::Resolver` to `clients::*::Client`
- reimplement `ClassValue`, `OpCodeValue`, `RCodeValue` and `TypeValue` as new types

## [0.4.1] - 2021-09-04

### Fixed

- fix documentation

## [0.4.0] - 2021-09-04

### Added

- add the `DName` marker-trait, for domain name types who own the domain name bytes
- add the `names` module for domain name types
- implement the `Default` trait on `ResolverConfig`

### Changed

- starting from this release the tags are prefixed with `v`.
  Old tags were adjusted accordingly.
- rename `Unrecognized*` errors to `Unknown*`, for compatibility with the language used
  in RFCs
- rename `RType` to `Type` and `RClass` to `Class`. These enums are used not only for
  records now, so the `R` prefix is obsolete.
- rename `RecordType` to `TypeValue` and `RecordClass` to `ClassValue`. These types are
  relevant not only for records, so the `Record` prefix is obsolete.
- rename `OperationCode` to `OpCodeValue`, for consistency with the rest of enum
  and value types
- move `Name` and `InlineName` structs to the newly added `names` module
- rename `ResolverConfig::new` to `ResolverConfig::with_nameserver`.
  `ResolverConfig::new` returns the default configuration now, without specifying a nameserver.

### Removed

- remove `ProtocolStrategy::Default`. `ProtocolStrategy::Udp` is now the default strategy
  in resolver configuration.

## [0.3.0] - 2021-08-13

### Added

- add a link to **ch4** in README

### Changed

- support leading digits in domain name labels `RFC 1101`

## [0.2.0] - 2021-08-12

### Fixed

- fix `Display` trait implementation. Padding, alignment and fill specifiers are
  supported now: `println!("{:+>32}", name)`

### Changed

- update dependencies to be stricter, using tilde specification
- cleanup documentation
- refactor templates for readability

## [0.1.0] - 2021-08-06

- Initial crate release.

[0.1.0]: https://github.com/r-bk/rsdns/releases/tag/v0.1.0
[0.2.0]: https://github.com/r-bk/rsdns/compare/v0.1.0...v0.2.0
[0.3.0]: https://github.com/r-bk/rsdns/compare/v0.2.0...v0.3.0
[0.4.0]: https://github.com/r-bk/rsdns/compare/v0.3.0...v0.4.0
[0.4.1]: https://github.com/r-bk/rsdns/compare/v0.4.0...v0.4.1
[0.5.0]: https://github.com/r-bk/rsdns/compare/v0.4.1...v0.5.0
[0.6.0]: https://github.com/r-bk/rsdns/compare/v0.5.0...v0.6.0
[0.7.0]: https://github.com/r-bk/rsdns/compare/v0.6.0...v0.7.0
[0.8.0]: https://github.com/r-bk/rsdns/compare/v0.7.0...v0.8.0
[0.9.0]: https://github.com/r-bk/rsdns/compare/v0.8.0...v0.9.0
[0.10.0]: https://github.com/r-bk/rsdns/compare/v0.9.0...v0.10.0
[0.11.0]: https://github.com/r-bk/rsdns/compare/v0.10.0...v0.11.0
[0.11.1]: https://github.com/r-bk/rsdns/compare/v0.11.0...v0.11.1
[0.12.0]: https://github.com/r-bk/rsdns/compare/v0.11.1...v0.12.0
[0.12.1]: https://github.com/r-bk/rsdns/compare/v0.12.0...v0.12.1
[0.13.0]: https://github.com/r-bk/rsdns/compare/v0.12.1...v0.13.0
[0.13.1]: https://github.com/r-bk/rsdns/compare/v0.13.0...v0.13.1
[0.13.2]: https://github.com/r-bk/rsdns/compare/v0.13.1...v0.13.2
[0.14.0]: https://github.com/r-bk/rsdns/compare/v0.13.1...v0.14.0
[0.15.0]: https://github.com/r-bk/rsdns/compare/v0.14.0...v0.15.0
[0.16.0]: https://github.com/r-bk/rsdns/compare/v0.15.0...v0.16.0
[0.17.0]: https://github.com/r-bk/rsdns/compare/v0.16.0...v0.17.0
[0.18.0]: https://github.com/r-bk/rsdns/compare/v0.17.0...v0.18.0
[0.19.0]: https://github.com/r-bk/rsdns/compare/v0.18.0...v0.19.0
[0.20.0]: https://github.com/r-bk/rsdns/compare/v0.19.0...v0.20.0
[0.21.0]: https://github.com/r-bk/rsdns/compare/v0.20.0...v0.21.0
[0.22.0]: https://github.com/r-bk/rsdns/compare/v0.21.0...v0.22.0
[0.23.0]: https://github.com/r-bk/rsdns/compare/v0.22.0...v0.23.0
[0.24.0]: https://github.com/r-bk/rsdns/compare/v0.23.0...v0.24.0
[0.24.1]: https://github.com/r-bk/rsdns/compare/v0.24.0...v0.24.1
[0.25.0]: https://github.com/r-bk/rsdns/compare/v0.24.1...v0.25.0
[0.26.0]: https://github.com/r-bk/rsdns/compare/v0.25.0...v0.26.0
[0.27.0]: https://github.com/r-bk/rsdns/compare/v0.26.0...v0.27.0
[0.28.0]: https://github.com/r-bk/rsdns/compare/v0.27.0...v0.28.0
[0.29.0]: https://github.com/r-bk/rsdns/compare/v0.28.0...v0.29.0
[0.30.0]: https://github.com/r-bk/rsdns/compare/v0.29.0...v0.30.0
[0.30.1]: https://github.com/r-bk/rsdns/compare/v0.30.0...v0.30.1
[0.31.0]: https://github.com/r-bk/rsdns/compare/v0.30.1...v0.31.0
[0.32.0]: https://github.com/r-bk/rsdns/compare/v0.31.0...v0.32.0
[0.33.0]: https://github.com/r-bk/rsdns/compare/v0.32.0...v0.33.0
[0.34.0]: https://github.com/r-bk/rsdns/compare/v0.33.0...v0.34.0
[0.35.0]: https://github.com/r-bk/rsdns/compare/v0.34.0...v0.35.0
