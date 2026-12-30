use crate::{
    Result,
    bytes::{Cursor, Reader},
    errors::{Error, kind},
    records::Class,
};
use core::{
    cmp::Ordering,
    fmt::{self, Display, Formatter, Write},
    str::FromStr,
};

const RFC3597_PFX: &str = "TYPE";

#[rustfmt::skip]
static NAMES: [&str; 272] = [
    /*  0 */ "", "A", "NS", "MD", "MF", "CNAME", "SOA", "MB", "MG", "MR", "NULL", "WKS", "PTR", "HINFO", "MINFO", "MX",
    /*  1 */ "TXT", "RP", "AFSDB", "X25", "ISDN", "RT", "NSAP", "NSAP-PTR", "SIG", "KEY", "PX", "GPOS", "AAAA", "LOC", "NXT", "EID",
    /*  2 */ "NIMLOC", "SRV", "ATMA", "NAPTR", "KX", "CERT", "A6", "DNAME", "SINK", "OPT", "APL", "DS", "SSHFP", "IPSECKEY", "RRSIG", "NSEC",
    /*  3 */ "DNSKEY", "DHCID", "NSEC3", "NSEC3PARAM", "TLSA", "SMIMEA", "", "HIP", "NINFO", "RKEY", "TALINK", "CDS", "CDNSKEY", "OPENPGPKEY", "CSYNC", "ZONEMD",
    /*  4 */ "SVCB", "HTTPS", "DSYNC", "HHIT", "BRID", "", "", "", "", "", "", "", "", "", "", "",
    /*  5 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /*  6 */ "", "", "", "SPF", "UINFO", "UID", "GID", "UNSPEC", "NID", "L32", "L64", "LP", "EUI48", "EUI64", "", "",
    /*  7 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /*  8 */ "NXNAME", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /*  9 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 10 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 11 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 12 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 13 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 14 */ "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    /* 15 */ "", "", "", "", "", "", "", "", "", "TKEY", "TSIG", "IXFR", "AXFR", "MAILB", "MAILA", "ANY",
    /* 16 */ "URI", "CAA", "AVC", "DOA", "AMTRELAY", "RESINFO", "WALLET", "", "", "", "", "", "", "", "", "",
];

#[rustfmt::skip]
static KNOWN: [u8; 272] = [
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// DNS record type.
///
/// This struct represents a `TYPE`[^rfc] value.
///
/// [`Type`] is a newtype encapsulating a `u16`. It has associated constants
/// that define the values currently supported by `rsdns`. Additionally, it
/// supports values currently not having a defined named constant, following
/// [RFC 3597].
///
/// [`Type`] follows [RFC 3597 section 5] to display unknown values.
///
/// # Examples
///
/// ```rust
/// # use rsdns::records::Type;
/// # use std::{error::Error, str::FromStr};
/// # fn foo() -> Result<(), Box<dyn Error>> {
/// // Type can be created from a u16
/// assert_eq!(Type::from(1), Type::A);
/// assert_eq!(Type::from(255), Type::ANY);
///
/// // Type can be created from a string
/// assert_eq!(Type::from_name("AAAA")?, Type::AAAA);
/// assert_eq!(Type::from_str("CNAME")?, Type::CNAME);
/// assert_eq!(Type::from_str("TYPE41")?, Type::OPT);
/// assert_eq!(Type::from_str("TYPE300")?, Type::from(300));
///
/// // Type's numerical value can be obtained as u16
/// assert_eq!(Type::A.value(), 1);
/// assert_eq!(Type::AAAA.value(), 28);
///
/// // Type name is accessible in constant time
/// assert_eq!(Type::AAAA.name(), Some("AAAA"));
/// assert_eq!(Type::from(1000).name(), None);
///
/// // Display implementation follows RFC3597
/// assert_eq!(format!("{}", Type::TXT), "TXT");
/// assert_eq!(format!("{}", Type::from(2900)), "TYPE2900");
/// assert_eq!(Type::from(1000).to_string(), "TYPE1000");
///
/// // Type can be compared to u16
/// assert_eq!(Type::from(28), 28);
/// assert!(Type::AAAA < 41);
/// # Ok(())
/// # }
/// # foo().unwrap();
/// ```
///
/// [^rfc]: [RFC 1035 section 3.2.2](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.2)
///
/// [RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html
/// [RFC 3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
#[derive(Copy, Clone, Ord, PartialOrd, Eq, PartialEq, Hash, Debug, Default)]
pub struct Type(u16);

impl Type {
    /// a host address (IPv4)
    pub const A: Type = Type::new(1);

    /// an authoritative name server
    pub const NS: Type = Type::new(2);

    /// a mail destination (obsolete - use [`Type::MX`])
    pub const MD: Type = Type::new(3);

    /// a mail forwarder (obsolete - use [`Type::MX`])
    pub const MF: Type = Type::new(4);

    /// the canonical name of an alias
    pub const CNAME: Type = Type::new(5);

    /// marks the start of a zone authority
    pub const SOA: Type = Type::new(6);

    /// a mailbox domain name
    pub const MB: Type = Type::new(7);

    /// a mail group member
    pub const MG: Type = Type::new(8);

    /// a mail rename domain name
    pub const MR: Type = Type::new(9);

    /// a NULL RR
    pub const NULL: Type = Type::new(10);

    /// a well known service description
    pub const WKS: Type = Type::new(11);

    /// a domain name pointer
    pub const PTR: Type = Type::new(12);

    /// host information
    pub const HINFO: Type = Type::new(13);

    /// mailbox or mail list information
    pub const MINFO: Type = Type::new(14);

    /// mail exchange
    pub const MX: Type = Type::new(15);

    /// text strings
    pub const TXT: Type = Type::new(16);

    /// responsible person
    /// [RFC 1183 section 2.2](https://www.rfc-editor.org/rfc/rfc1183.html#section-2.2)
    pub const RP: Type = Type::new(17);

    /// AFS database location
    /// [RFC 1183 section 1](https://www.rfc-editor.org/rfc/rfc1183.html#section-1)
    pub const AFSDB: Type = Type::new(18);

    /// X.25 PSDN address
    /// [RFC 1183 section 3.1](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.1)
    pub const X25: Type = Type::new(19);

    /// ISDN address
    /// [RFC 1183 section 3.2](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.2)
    pub const ISDN: Type = Type::new(20);

    /// route through
    /// [RFC 1183 section 3.3](https://www.rfc-editor.org/rfc/rfc1183.html#section-3.3)
    pub const RT: Type = Type::new(21);

    /// NSAP address
    /// [RFC 1706 section 5](https://www.rfc-editor.org/rfc/rfc1706.html#section-5)
    pub const NSAP: Type = Type::new(22);

    /// domain name pointer, NSAP style (deprecated)
    /// [RFC 1348](https://www.rfc-editor.org/rfc/rfc1348.html)
    pub const NSAP_PTR: Type = Type::new(23);

    /// security signature
    /// [RFC 2535 section 4.1](https://www.rfc-editor.org/rfc/rfc2535.html#section-4.1)
    pub const SIG: Type = Type::new(24);

    /// security key
    /// [RFC 2535 section 3.1](https://www.rfc-editor.org/rfc/rfc2535.html#section-3.1)
    pub const KEY: Type = Type::new(25);

    /// X.400 mail mapping information
    /// [RFC 2163 section 4](https://www.rfc-editor.org/rfc/rfc2163.html#section-4)
    pub const PX: Type = Type::new(26);

    /// geographical position
    /// [RFC 1712 section 3](https://www.rfc-editor.org/rfc/rfc1712.html#section-3)
    pub const GPOS: Type = Type::new(27);

    /// a host address (IPv6)
    /// [RFC 3596 section 2.1](https://www.rfc-editor.org/rfc/rfc3596.html#section-2.1)
    pub const AAAA: Type = Type::new(28);

    /// location information
    /// [RFC 1876 section 2](https://www.rfc-editor.org/rfc/rfc1876.html#section-2)
    pub const LOC: Type = Type::new(29);

    /// next domain (obsolete - use [`Type::NSEC`])
    /// [RFC 2535 section 5](https://www.rfc-editor.org/rfc/rfc2535.html#section-5)
    pub const NXT: Type = Type::new(30);

    /// endpoint identifier
    /// [draft-ietf-nimrod-dns-01 section 1.1](http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt)
    pub const EID: Type = Type::new(31);

    /// Nimrod locator
    /// [draft-ietf-nimrod-dns-01 section 1.2](http://ana-3.lcs.mit.edu/~jnc/nimrod/dns.txt)
    pub const NIMLOC: Type = Type::new(32);

    /// service locator
    /// [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782.html)
    pub const SRV: Type = Type::new(33);

    /// ATM address
    /// [AF-DANS-0152.000 section 4.3](https://www.broadband-forum.org/download/af-dans-0152.000.pdf)
    pub const ATMA: Type = Type::new(34);

    /// naming authority pointer
    /// [RFC 3403 section 4.1](https://www.rfc-editor.org/rfc/rfc3403.html#section-4.1)
    pub const NAPTR: Type = Type::new(35);

    /// key exchanger
    /// [RFC 2230 section 3.1](https://www.rfc-editor.org/rfc/rfc2230.html#section-3.1)
    pub const KX: Type = Type::new(36);

    /// certificate
    /// [RFC 4398 section 2](https://www.rfc-editor.org/rfc/rfc4398.html#section-2)
    pub const CERT: Type = Type::new(37);

    /// IPv6 address (obsolete - use [`Type::AAAA`])
    /// [RFC 2874 section 3.1](https://www.rfc-editor.org/rfc/rfc2874.html#section-3.1)
    pub const A6: Type = Type::new(38);

    /// subtree redirection
    /// [RFC 6672 section 2.1](https://www.rfc-editor.org/rfc/rfc6672.html#section-2.1)
    pub const DNAME: Type = Type::new(39);

    /// kitchen sink
    /// [draft-eastlake-kitchen-sink-02 section 2](https://datatracker.ietf.org/doc/html/draft-eastlake-kitchen-sink-02#section-2)
    pub const SINK: Type = Type::new(40);

    /// EDNS(0) OPT pseudo-record [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.html#section-6)
    pub const OPT: Type = Type::new(41);

    /// address prefix list
    /// [RFC 3123 section 4](https://www.rfc-editor.org/rfc/rfc3123.html#section-4)
    pub const APL: Type = Type::new(42);

    /// delegation signer
    /// [RFC 4034 section 5](https://www.rfc-editor.org/rfc/rfc4034.html#section-5)
    pub const DS: Type = Type::new(43);

    /// SSH key fingerprint
    /// [RFC 4255 section 3.1](https://www.rfc-editor.org/rfc/rfc4255.html#section-3.1)
    pub const SSHFP: Type = Type::new(44);

    /// IPsec keying material
    /// [RFC 4025 section 2.1](https://www.rfc-editor.org/rfc/rfc4025.html#section-2.1)
    pub const IPSECKEY: Type = Type::new(45);

    /// resource record signature
    /// [RFC 4034 section 3](https://www.rfc-editor.org/rfc/rfc4034.html#section-3)
    pub const RRSIG: Type = Type::new(46);

    /// next secure record
    /// [RFC 4034 section 4](https://www.rfc-editor.org/rfc/rfc4034.html#section-4)
    pub const NSEC: Type = Type::new(47);

    /// DNS public key
    /// [RFC 4034 section 2](https://www.rfc-editor.org/rfc/rfc4034.html#section-2)
    pub const DNSKEY: Type = Type::new(48);

    /// DHCP information
    /// [RFC 4701 section 3](https://www.rfc-editor.org/rfc/rfc4701.html#section-3)
    pub const DHCID: Type = Type::new(49);

    /// hashed next secure record
    /// [RFC 5155 section 3](https://www.rfc-editor.org/rfc/rfc5155.html#section-3)
    pub const NSEC3: Type = Type::new(50);

    /// NSEC3 parameters
    /// [RFC 5155 section 4](https://www.rfc-editor.org/rfc/rfc5155.html#section-4)
    pub const NSEC3PARAM: Type = Type::new(51);

    /// TLS certificate association
    /// [RFC 6698 section 2.1](https://www.rfc-editor.org/rfc/rfc6698.html#section-2.1)
    pub const TLSA: Type = Type::new(52);

    /// S/MIME certificate association
    /// [RFC 8162 section 2](https://www.rfc-editor.org/rfc/rfc8162.html#section-2)
    pub const SMIMEA: Type = Type::new(53);

    /// host identity protocol
    /// [RFC 8005 section 5](https://www.rfc-editor.org/rfc/rfc8005.html#section-5)
    pub const HIP: Type = Type::new(55);

    /// zone status information
    /// [draft-reid-dnsext-zs-01 section 5](https://datatracker.ietf.org/doc/html/draft-reid-dnsext-zs-01#section-5)
    pub const NINFO: Type = Type::new(56);

    /// resource key
    /// [draft-reid-dnsext-rkey-00 section 3](https://datatracker.ietf.org/doc/html/draft-reid-dnsext-rkey-00#section-3)
    pub const RKEY: Type = Type::new(57);

    /// trust anchor link
    /// [draft-wijngaards-dnsop-trust-history-02 section 2](https://datatracker.ietf.org/doc/html/draft-wijngaards-dnsop-trust-history-02#section-2)
    pub const TALINK: Type = Type::new(58);

    /// child DS
    /// [RFC 7344 section 3.1](https://www.rfc-editor.org/rfc/rfc7344.html#section-3.1)
    pub const CDS: Type = Type::new(59);

    /// child DNSKEY
    /// [RFC 7344 section 3.2](https://www.rfc-editor.org/rfc/rfc7344.html#section-3.2)
    pub const CDNSKEY: Type = Type::new(60);

    /// OpenPGP public key
    /// [RFC 7929 section 2](https://www.rfc-editor.org/rfc/rfc7929.html#section-2)
    pub const OPENPGPKEY: Type = Type::new(61);

    /// child-to-parent synchronization
    /// [RFC 7477 section 2.1.1](https://www.rfc-editor.org/rfc/rfc7477.html#section-2.1.1)
    pub const CSYNC: Type = Type::new(62);

    /// message digest over zone data
    /// [RFC 8976 section 2](https://www.rfc-editor.org/rfc/rfc8976.html#section-2)
    pub const ZONEMD: Type = Type::new(63);

    /// service binding
    /// [RFC 9460 section 2.2](https://www.rfc-editor.org/rfc/rfc9460.html#section-2.2)
    pub const SVCB: Type = Type::new(64);

    /// HTTPS service binding
    /// [RFC 9460 section 9](https://www.rfc-editor.org/rfc/rfc9460.html#section-9)
    pub const HTTPS: Type = Type::new(65);

    /// location of a synchronization endpoint
    /// [RFC 9859 section 2.1](https://www.rfc-editor.org/rfc/rfc9859.html#section-2.1)
    pub const DSYNC: Type = Type::new(66);

    /// hierarchical host identity tag
    /// [RFC 9886 section 5.1](https://www.rfc-editor.org/rfc/rfc9886.html#section-5.1)
    pub const HHIT: Type = Type::new(67);

    /// UAS broadcast remote identification
    /// [RFC 9886 section 5.2](https://www.rfc-editor.org/rfc/rfc9886.html#section-5.2)
    pub const BRID: Type = Type::new(68);

    /// sender policy framework, discontinued in favor of [`Type::TXT`]
    /// [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html#section-14.1)
    pub const SPF: Type = Type::new(99);

    /// reserved by IANA
    /// [IANA](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)
    pub const UINFO: Type = Type::new(100);

    /// reserved by IANA
    /// [IANA](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)
    pub const UID: Type = Type::new(101);

    /// reserved by IANA
    /// [IANA](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)
    pub const GID: Type = Type::new(102);

    /// reserved by IANA
    /// [IANA](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-4)
    pub const UNSPEC: Type = Type::new(103);

    /// node identifier
    /// [RFC 6742 section 2.1](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.1)
    pub const NID: Type = Type::new(104);

    /// 32-bit locator
    /// [RFC 6742 section 2.2](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.2)
    pub const L32: Type = Type::new(105);

    /// 64-bit locator
    /// [RFC 6742 section 2.3](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.3)
    pub const L64: Type = Type::new(106);

    /// locator pointer
    /// [RFC 6742 section 2.4](https://www.rfc-editor.org/rfc/rfc6742.html#section-2.4)
    pub const LP: Type = Type::new(107);

    /// EUI-48 address
    /// [RFC 7043 section 3](https://www.rfc-editor.org/rfc/rfc7043.html#section-3)
    pub const EUI48: Type = Type::new(108);

    /// EUI-64 address
    /// [RFC 7043 section 4](https://www.rfc-editor.org/rfc/rfc7043.html#section-4)
    pub const EUI64: Type = Type::new(109);

    /// a nonexistent name, in the type bitmap of an NSEC or NSEC3 record that denies it
    /// [RFC 9824 section 2](https://www.rfc-editor.org/rfc/rfc9824.html#section-2)
    pub const NXNAME: Type = Type::new(128);

    /// transaction key
    /// [RFC 2930 section 2](https://www.rfc-editor.org/rfc/rfc2930.html#section-2)
    pub const TKEY: Type = Type::new(249);

    /// transaction signature
    /// [RFC 8945 section 4.1](https://www.rfc-editor.org/rfc/rfc8945.html#section-4.1)
    pub const TSIG: Type = Type::new(250);

    /// a request for an incremental transfer of a zone
    /// [RFC 1995 section 3](https://www.rfc-editor.org/rfc/rfc1995.html#section-3)
    pub const IXFR: Type = Type::new(251);

    /// a request for a transfer of an entire zone
    pub const AXFR: Type = Type::new(252);

    /// a request for mailbox-related records (MB, MG or MR)
    pub const MAILB: Type = Type::new(253);

    /// a request for mail agent RRs (Obsolete - see [`Type::MX`])
    pub const MAILA: Type = Type::new(254);

    /// a request for all records
    pub const ANY: Type = Type::new(255);

    /// uniform resource identifier
    /// [RFC 7553 section 4](https://www.rfc-editor.org/rfc/rfc7553.html#section-4)
    pub const URI: Type = Type::new(256);

    /// Certification Authority Authorization
    /// [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659.html)
    pub const CAA: Type = Type::new(257);

    /// application visibility and control
    /// [IANA template](https://www.iana.org/assignments/dns-parameters/AVC/avc-completed-template)
    pub const AVC: Type = Type::new(258);

    /// digital object architecture
    /// [draft-durand-doa-over-dns-02 section 3](https://datatracker.ietf.org/doc/html/draft-durand-doa-over-dns-02#section-3)
    pub const DOA: Type = Type::new(259);

    /// automatic multicast tunneling relay
    /// [RFC 8777 section 4](https://www.rfc-editor.org/rfc/rfc8777.html#section-4)
    pub const AMTRELAY: Type = Type::new(260);

    /// resolver information
    /// [RFC 9606 section 4](https://www.rfc-editor.org/rfc/rfc9606.html#section-4)
    pub const RESINFO: Type = Type::new(261);

    /// public wallet address
    /// [IANA template](https://www.iana.org/assignments/dns-parameters/WALLET/wallet-completed-template)
    pub const WALLET: Type = Type::new(262);

    /// DNSSEC trust authority
    /// [Deploying DNSSEC Without a Signed Root, section 3.1](http://www.watson.org/~weiler/INI1999-19.pdf)
    pub const TA: Type = Type::new(32768);

    /// DNSSEC lookaside validation (obsolete)
    /// [RFC 4431 section 2](https://www.rfc-editor.org/rfc/rfc4431.html#section-2)
    pub const DLV: Type = Type::new(32769);

    #[cfg(test)]
    #[allow(missing_docs)]
    pub const VALUES: [Type; 95] = [
        Self::A,
        Self::NS,
        Self::MD,
        Self::MF,
        Self::CNAME,
        Self::SOA,
        Self::MB,
        Self::MG,
        Self::MR,
        Self::NULL,
        Self::WKS,
        Self::PTR,
        Self::HINFO,
        Self::MINFO,
        Self::MX,
        Self::TXT,
        Self::RP,
        Self::AFSDB,
        Self::X25,
        Self::ISDN,
        Self::RT,
        Self::NSAP,
        Self::NSAP_PTR,
        Self::SIG,
        Self::KEY,
        Self::PX,
        Self::GPOS,
        Self::AAAA,
        Self::LOC,
        Self::NXT,
        Self::EID,
        Self::NIMLOC,
        Self::SRV,
        Self::ATMA,
        Self::NAPTR,
        Self::KX,
        Self::CERT,
        Self::A6,
        Self::DNAME,
        Self::SINK,
        Self::OPT,
        Self::APL,
        Self::DS,
        Self::SSHFP,
        Self::IPSECKEY,
        Self::RRSIG,
        Self::NSEC,
        Self::DNSKEY,
        Self::DHCID,
        Self::NSEC3,
        Self::NSEC3PARAM,
        Self::TLSA,
        Self::SMIMEA,
        Self::HIP,
        Self::NINFO,
        Self::RKEY,
        Self::TALINK,
        Self::CDS,
        Self::CDNSKEY,
        Self::OPENPGPKEY,
        Self::CSYNC,
        Self::ZONEMD,
        Self::SVCB,
        Self::HTTPS,
        Self::DSYNC,
        Self::HHIT,
        Self::BRID,
        Self::SPF,
        Self::UINFO,
        Self::UID,
        Self::GID,
        Self::UNSPEC,
        Self::NID,
        Self::L32,
        Self::L64,
        Self::LP,
        Self::EUI48,
        Self::EUI64,
        Self::NXNAME,
        Self::TKEY,
        Self::TSIG,
        Self::IXFR,
        Self::AXFR,
        Self::MAILB,
        Self::MAILA,
        Self::ANY,
        Self::URI,
        Self::CAA,
        Self::AVC,
        Self::DOA,
        Self::AMTRELAY,
        Self::RESINFO,
        Self::WALLET,
        Self::TA,
        Self::DLV,
    ];

    #[inline]
    const fn new(v: u16) -> Self {
        Self(v)
    }

    /// Returns the name of a Type in constant time.
    ///
    /// Returns `None` if the Type value doesn't have a defined named constant.
    ///
    /// To convert a Type to string following [RFC3597 section 5] see
    /// [`Type::fmt`].
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert_eq!(Type::CNAME.name(), Some("CNAME"));
    /// assert_eq!(Type::from(u16::MAX).name(), None);
    /// ```
    ///
    /// [RFC3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    #[inline]
    pub fn name(self) -> Option<&'static str> {
        match self {
            Type::TA => Some("TA"),
            Type::DLV => Some("DLV"),
            _ => NAMES
                .get(self.value() as usize)
                .copied()
                .filter(|name| !name.is_empty()),
        }
    }

    /// Returns the Type numerical value as `u16`.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert_eq!(Type::AAAA.value(), 28);
    /// assert_eq!(Type::from(333).value(), 333);
    /// ```
    #[inline]
    pub const fn value(self) -> u16 {
        self.0
    }

    /// Checks if this is a data-type value.
    ///
    /// [RFC 6895 section 3.1](https://www.rfc-editor.org/rfc/rfc6895.html#section-3.1)
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert_eq!(Type::A.is_data_type(), true);
    /// assert_eq!(Type::ANY.is_data_type(), false);
    /// assert_eq!(Type::from(u16::MAX).is_data_type(), false);
    /// ```
    #[inline]
    pub fn is_data_type(self) -> bool {
        (0x0001 <= self.0 && self.0 <= 0x007F) || (0x0100 <= self.0 && self.0 <= 0xEFFF)
    }

    /// Checks if this is a question-type or a meta-type value.
    ///
    /// [RFC 6895 section 3.1](https://www.rfc-editor.org/rfc/rfc6895.html#section-3.1)
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert_eq!(Type::ANY.is_meta_type(), true);
    /// assert_eq!(Type::A.is_meta_type(), false);
    /// assert_eq!(Type::from(u16::MAX).is_meta_type(), false);
    /// ```
    #[inline]
    pub fn is_meta_type(self) -> bool {
        0x0080 <= self.0 && self.0 <= 0x00FF
    }

    /// Creates a Type from a type name.
    ///
    /// `name` is expected to be an all-capital name of a type,
    /// as returned from [`Type::name`]. Names of types with no defined named
    /// constant are not recognized. The comparison is case-sensitive.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{records::Type, Error};
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(Type::from_name("CNAME")?, Type::CNAME);
    /// assert!(Type::from_name("UNKNOWN").is_err());
    /// assert!(Type::from_name("Cname").is_err());
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// - [`UNKNOWN_TYPE_NAME`] - the type name is not recognized
    ///
    /// [`UNKNOWN_TYPE_NAME`]: crate::errors::kind::UNKNOWN_TYPE_NAME
    pub fn from_name(name: &str) -> core::result::Result<Self, Error> {
        match name.len() {
            1 => match name {
                "A" => Ok(Type::A),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            2 => match name {
                "NS" => Ok(Type::NS),
                "MX" => Ok(Type::MX),
                "MD" => Ok(Type::MD),
                "MF" => Ok(Type::MF),
                "MB" => Ok(Type::MB),
                "MG" => Ok(Type::MG),
                "MR" => Ok(Type::MR),
                "DS" => Ok(Type::DS),
                "RP" => Ok(Type::RP),
                "PX" => Ok(Type::PX),
                "KX" => Ok(Type::KX),
                "LP" => Ok(Type::LP),
                "RT" => Ok(Type::RT),
                "A6" => Ok(Type::A6),
                "TA" => Ok(Type::TA),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            3 => match name {
                "SOA" => Ok(Type::SOA),
                "TXT" => Ok(Type::TXT),
                "SRV" => Ok(Type::SRV),
                "OPT" => Ok(Type::OPT),
                "PTR" => Ok(Type::PTR),
                "ANY" => Ok(Type::ANY),
                "WKS" => Ok(Type::WKS),
                "CAA" => Ok(Type::CAA),
                "SPF" => Ok(Type::SPF),
                "CDS" => Ok(Type::CDS),
                "LOC" => Ok(Type::LOC),
                "URI" => Ok(Type::URI),
                "KEY" => Ok(Type::KEY),
                "APL" => Ok(Type::APL),
                "HIP" => Ok(Type::HIP),
                "NID" => Ok(Type::NID),
                "L32" => Ok(Type::L32),
                "L64" => Ok(Type::L64),
                "UID" => Ok(Type::UID),
                "GID" => Ok(Type::GID),
                "X25" => Ok(Type::X25),
                "SIG" => Ok(Type::SIG),
                "NXT" => Ok(Type::NXT),
                "DLV" => Ok(Type::DLV),
                "EID" => Ok(Type::EID),
                "AVC" => Ok(Type::AVC),
                "DOA" => Ok(Type::DOA),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            4 => match name {
                "AAAA" => Ok(Type::AAAA),
                "NULL" => Ok(Type::NULL),
                "AXFR" => Ok(Type::AXFR),
                "TLSA" => Ok(Type::TLSA),
                "SVCB" => Ok(Type::SVCB),
                "NSEC" => Ok(Type::NSEC),
                "CERT" => Ok(Type::CERT),
                "NSAP" => Ok(Type::NSAP),
                "GPOS" => Ok(Type::GPOS),
                "TKEY" => Ok(Type::TKEY),
                "TSIG" => Ok(Type::TSIG),
                "IXFR" => Ok(Type::IXFR),
                "ISDN" => Ok(Type::ISDN),
                "HHIT" => Ok(Type::HHIT),
                "BRID" => Ok(Type::BRID),
                "ATMA" => Ok(Type::ATMA),
                "SINK" => Ok(Type::SINK),
                "RKEY" => Ok(Type::RKEY),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            5 => match name {
                "CNAME" => Ok(Type::CNAME),
                "HINFO" => Ok(Type::HINFO),
                "MINFO" => Ok(Type::MINFO),
                "MAILB" => Ok(Type::MAILB),
                "MAILA" => Ok(Type::MAILA),
                "SSHFP" => Ok(Type::SSHFP),
                "NAPTR" => Ok(Type::NAPTR),
                "HTTPS" => Ok(Type::HTTPS),
                "RRSIG" => Ok(Type::RRSIG),
                "NSEC3" => Ok(Type::NSEC3),
                "DNAME" => Ok(Type::DNAME),
                "DHCID" => Ok(Type::DHCID),
                "AFSDB" => Ok(Type::AFSDB),
                "CSYNC" => Ok(Type::CSYNC),
                "DSYNC" => Ok(Type::DSYNC),
                "EUI48" => Ok(Type::EUI48),
                "EUI64" => Ok(Type::EUI64),
                "UINFO" => Ok(Type::UINFO),
                "NINFO" => Ok(Type::NINFO),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            6 => match name {
                "DNSKEY" => Ok(Type::DNSKEY),
                "SMIMEA" => Ok(Type::SMIMEA),
                "ZONEMD" => Ok(Type::ZONEMD),
                "NXNAME" => Ok(Type::NXNAME),
                "UNSPEC" => Ok(Type::UNSPEC),
                "NIMLOC" => Ok(Type::NIMLOC),
                "WALLET" => Ok(Type::WALLET),
                "TALINK" => Ok(Type::TALINK),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            7 => match name {
                "CDNSKEY" => Ok(Type::CDNSKEY),
                "RESINFO" => Ok(Type::RESINFO),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            8 => match name {
                "IPSECKEY" => Ok(Type::IPSECKEY),
                "NSAP-PTR" => Ok(Type::NSAP_PTR),
                "AMTRELAY" => Ok(Type::AMTRELAY),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            10 => match name {
                "NSEC3PARAM" => Ok(Type::NSEC3PARAM),
                "OPENPGPKEY" => Ok(Type::OPENPGPKEY),
                _ => kind::UNKNOWN_TYPE_NAME.into(),
            },
            _ => kind::UNKNOWN_TYPE_NAME.into(),
        }
    }

    /// Checks if the Type value equals one of the defined named constants.
    ///
    /// This is implemented as an `O(1)` operation.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert!(Type::AAAA.is_defined());
    /// assert!(!Type::from(1000).is_defined());
    /// ```
    #[inline]
    pub fn is_defined(self) -> bool {
        let val = self.value() as usize;
        if val < KNOWN.len() {
            KNOWN[val] != 0
        } else {
            matches!(self, Type::TA | Type::DLV)
        }
    }

    /// Checks if the data of a record of this type in class `rclass` has the
    /// format that *rsdns* reads for the type.
    ///
    /// The specifications of a few types define them in class `IN` alone: `A`,
    /// `A6`, `AAAA`, `APL`, `ATMA`, `DHCID`, `EID`, `HTTPS`, `KX`, `NIMLOC`,
    /// `NSAP`, `PX`, `SRV`, `SVCB` and `WKS`.
    /// This method returns `false` for these types in other classes, and
    /// `true` otherwise, also for a type whose records *rsdns* skips for
    /// another reason, such as an unknown type.
    ///
    /// The records iterator skips the records for which this method returns
    /// `false`, and [`RecordSet::from_msg`] fails on them.
    /// [`MessageReader::record_data`] reads the data type that the caller
    /// asks for, in any class.
    ///
    /// [`RecordSet::from_msg`]: crate::records::RecordSet::from_msg
    /// [`MessageReader::record_data`]: crate::message::reader::MessageReader::record_data
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::{Class, Type};
    /// assert!(Type::A.is_read_in(Class::IN));
    /// assert!(!Type::A.is_read_in(Class::CH));
    /// assert!(!Type::AAAA.is_read_in(Class::CH));
    /// assert!(Type::TXT.is_read_in(Class::CH));
    /// ```
    #[inline]
    pub fn is_read_in(self, rclass: Class) -> bool {
        match self {
            Type::A
            | Type::A6
            | Type::AAAA
            | Type::APL
            | Type::ATMA
            | Type::DHCID
            | Type::EID
            | Type::HTTPS
            | Type::KX
            | Type::NIMLOC
            | Type::NSAP
            | Type::PX
            | Type::SRV
            | Type::SVCB
            | Type::WKS => rclass == Class::IN,
            _ => true,
        }
    }
}

impl From<u16> for Type {
    #[inline]
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl Display for Type {
    /// Formats a Type as specified in [RFC3597 section 5].
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::records::Type;
    /// assert_eq!(format!("{}", Type::AAAA), "AAAA");
    /// assert_eq!(format!("{}", Type::from(2000)), "TYPE2000");
    /// assert_eq!(Type::from(1111).to_string(), "TYPE1111");
    /// ```
    ///
    /// [RFC3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.pad(name),
            None => {
                let mut buf = arrayvec::ArrayString::<32>::new();
                write!(&mut buf, "{}{}", RFC3597_PFX, self.0)?;
                f.pad(buf.as_str())
            }
        }
    }
}

impl PartialEq<u16> for Type {
    #[inline]
    fn eq(&self, other: &u16) -> bool {
        self.0 == *other
    }
}

impl PartialOrd<u16> for Type {
    #[inline]
    fn partial_cmp(&self, other: &u16) -> Option<Ordering> {
        self.0.partial_cmp(other)
    }
}

impl Reader<Type> for Cursor<'_> {
    #[inline]
    fn read(&mut self) -> Result<Type> {
        Ok(Type::from(self.u16_be()?))
    }
}

impl FromStr for Type {
    type Err = Error;

    /// Creates a Type from a string.
    ///
    /// The string `s` is expected to be a Type name or a display value
    /// as returned from [`Type::fmt`] for unknown types.
    ///
    /// # Examples
    /// ```rust
    /// # use rsdns::{records::Type, Error};
    /// # use core::str::FromStr;
    /// # fn foo() -> Result<(), Error> {
    /// assert_eq!(Type::from_str("AAAA")?, Type::AAAA);
    /// assert_eq!(Type::from_str("TYPE41")?, Type::OPT);
    /// assert_eq!(Type::from_str("TYPE300")?, Type::from(300));
    ///
    /// assert!(Type::from_str("Aaaa").is_err());
    /// assert!(Type::from_str("Type41").is_err());
    /// assert!(Type::from_str("TYPE65536").is_err());  // exceeds u16::MAX
    /// # Ok(())
    /// # }
    /// # foo().unwrap();
    /// ```
    #[inline]
    fn from_str(s: &str) -> core::result::Result<Self, Self::Err> {
        if let Ok(t) = Self::from_name(s) {
            return Ok(t);
        }
        if let Some(sfx) = s.strip_prefix(RFC3597_PFX) {
            match sfx.parse::<u16>() {
                Ok(v) => Ok(Type::from(v)),
                _ => kind::BAD_TYPE.into(),
            }
        } else {
            kind::BAD_TYPE.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exercises the classes in which rsdns reads each type. Simulates every
    // defined type in the classes IN, CH, HS, NONE and ANY.
    #[test]
    fn test_is_read_in() {
        let in_only = [
            Type::A,
            Type::A6,
            Type::AAAA,
            Type::APL,
            Type::ATMA,
            Type::DHCID,
            Type::EID,
            Type::HTTPS,
            Type::KX,
            Type::NIMLOC,
            Type::NSAP,
            Type::PX,
            Type::SRV,
            Type::SVCB,
            Type::WKS,
        ];
        for i in 0..=u16::MAX {
            let t = Type::from(i);
            if !t.is_defined() {
                continue;
            }
            for c in [Class::IN, Class::CH, Class::HS, Class::NONE, Class::ANY] {
                // the IN-only types in IN, the others anywhere
                let expected = !in_only.contains(&t) || c == Class::IN;
                assert_eq!(t.is_read_in(c), expected, "{t} {c}");
            }
        }
    }

    // Every constant has its name, and a value without a constant has none.
    #[test]
    fn test_name() {
        // the name of every constant
        assert_eq!(Type::A.name(), Some("A"));
        assert_eq!(Type::NS.name(), Some("NS"));
        assert_eq!(Type::MD.name(), Some("MD"));
        assert_eq!(Type::MF.name(), Some("MF"));
        assert_eq!(Type::CNAME.name(), Some("CNAME"));
        assert_eq!(Type::SOA.name(), Some("SOA"));
        assert_eq!(Type::MB.name(), Some("MB"));
        assert_eq!(Type::MG.name(), Some("MG"));
        assert_eq!(Type::MR.name(), Some("MR"));
        assert_eq!(Type::NULL.name(), Some("NULL"));
        assert_eq!(Type::WKS.name(), Some("WKS"));
        assert_eq!(Type::PTR.name(), Some("PTR"));
        assert_eq!(Type::HINFO.name(), Some("HINFO"));
        assert_eq!(Type::MINFO.name(), Some("MINFO"));
        assert_eq!(Type::MX.name(), Some("MX"));
        assert_eq!(Type::TXT.name(), Some("TXT"));
        assert_eq!(Type::AAAA.name(), Some("AAAA"));
        assert_eq!(Type::SRV.name(), Some("SRV"));
        assert_eq!(Type::OPT.name(), Some("OPT"));
        assert_eq!(Type::AXFR.name(), Some("AXFR"));
        assert_eq!(Type::MAILB.name(), Some("MAILB"));
        assert_eq!(Type::MAILA.name(), Some("MAILA"));
        assert_eq!(Type::ANY.name(), Some("ANY"));
        assert_eq!(Type::CAA.name(), Some("CAA"));
        assert_eq!(Type::SPF.name(), Some("SPF"));
        assert_eq!(Type::DS.name(), Some("DS"));
        assert_eq!(Type::SSHFP.name(), Some("SSHFP"));
        assert_eq!(Type::TLSA.name(), Some("TLSA"));
        assert_eq!(Type::NAPTR.name(), Some("NAPTR"));
        assert_eq!(Type::SVCB.name(), Some("SVCB"));
        assert_eq!(Type::HTTPS.name(), Some("HTTPS"));
        assert_eq!(Type::DNSKEY.name(), Some("DNSKEY"));
        assert_eq!(Type::RRSIG.name(), Some("RRSIG"));
        assert_eq!(Type::NSEC.name(), Some("NSEC"));
        assert_eq!(Type::NSEC3.name(), Some("NSEC3"));
        assert_eq!(Type::NSEC3PARAM.name(), Some("NSEC3PARAM"));
        assert_eq!(Type::CDS.name(), Some("CDS"));
        assert_eq!(Type::CDNSKEY.name(), Some("CDNSKEY"));
        assert_eq!(Type::RP.name(), Some("RP"));
        assert_eq!(Type::LOC.name(), Some("LOC"));
        assert_eq!(Type::CERT.name(), Some("CERT"));
        assert_eq!(Type::DNAME.name(), Some("DNAME"));
        assert_eq!(Type::IPSECKEY.name(), Some("IPSECKEY"));
        assert_eq!(Type::DHCID.name(), Some("DHCID"));
        assert_eq!(Type::SMIMEA.name(), Some("SMIMEA"));
        assert_eq!(Type::OPENPGPKEY.name(), Some("OPENPGPKEY"));
        assert_eq!(Type::URI.name(), Some("URI"));
        assert_eq!(Type::AFSDB.name(), Some("AFSDB"));
        assert_eq!(Type::NSAP.name(), Some("NSAP"));
        assert_eq!(Type::KEY.name(), Some("KEY"));
        assert_eq!(Type::PX.name(), Some("PX"));
        assert_eq!(Type::GPOS.name(), Some("GPOS"));
        assert_eq!(Type::KX.name(), Some("KX"));
        assert_eq!(Type::APL.name(), Some("APL"));
        assert_eq!(Type::CSYNC.name(), Some("CSYNC"));
        assert_eq!(Type::ZONEMD.name(), Some("ZONEMD"));
        assert_eq!(Type::HIP.name(), Some("HIP"));
        assert_eq!(Type::DSYNC.name(), Some("DSYNC"));
        assert_eq!(Type::NID.name(), Some("NID"));
        assert_eq!(Type::L32.name(), Some("L32"));
        assert_eq!(Type::L64.name(), Some("L64"));
        assert_eq!(Type::LP.name(), Some("LP"));
        assert_eq!(Type::EUI48.name(), Some("EUI48"));
        assert_eq!(Type::EUI64.name(), Some("EUI64"));
        assert_eq!(Type::RESINFO.name(), Some("RESINFO"));
        assert_eq!(Type::NXNAME.name(), Some("NXNAME"));
        assert_eq!(Type::TKEY.name(), Some("TKEY"));
        assert_eq!(Type::TSIG.name(), Some("TSIG"));
        assert_eq!(Type::IXFR.name(), Some("IXFR"));
        assert_eq!(Type::UINFO.name(), Some("UINFO"));
        assert_eq!(Type::UID.name(), Some("UID"));
        assert_eq!(Type::GID.name(), Some("GID"));
        assert_eq!(Type::UNSPEC.name(), Some("UNSPEC"));
        assert_eq!(Type::X25.name(), Some("X25"));
        assert_eq!(Type::ISDN.name(), Some("ISDN"));
        assert_eq!(Type::RT.name(), Some("RT"));
        assert_eq!(Type::NSAP_PTR.name(), Some("NSAP-PTR"));
        assert_eq!(Type::SIG.name(), Some("SIG"));
        assert_eq!(Type::NXT.name(), Some("NXT"));
        assert_eq!(Type::A6.name(), Some("A6"));
        assert_eq!(Type::AMTRELAY.name(), Some("AMTRELAY"));
        assert_eq!(Type::HHIT.name(), Some("HHIT"));
        assert_eq!(Type::BRID.name(), Some("BRID"));
        assert_eq!(Type::DLV.name(), Some("DLV"));
        assert_eq!(Type::from(32770).name(), None);
        assert_eq!(Type::EID.name(), Some("EID"));
        assert_eq!(Type::NIMLOC.name(), Some("NIMLOC"));
        assert_eq!(Type::ATMA.name(), Some("ATMA"));
        assert_eq!(Type::SINK.name(), Some("SINK"));
        assert_eq!(Type::NINFO.name(), Some("NINFO"));
        assert_eq!(Type::AVC.name(), Some("AVC"));
        assert_eq!(Type::WALLET.name(), Some("WALLET"));
        assert_eq!(Type::RKEY.name(), Some("RKEY"));
        assert_eq!(Type::TALINK.name(), Some("TALINK"));
        assert_eq!(Type::DOA.name(), Some("DOA"));
        assert_eq!(Type::from(32767).name(), None);
        assert_eq!(Type::TA.name(), Some("TA"));

        // every value of the table: the name of its constant, or none
        for (i, name) in NAMES.iter().enumerate() {
            let type_ = Type::from(i as u16);
            match type_ {
                Type::A => assert_eq!(Type::A.name(), Some(*name)),
                Type::NS => assert_eq!(Type::NS.name(), Some(*name)),
                Type::MD => assert_eq!(Type::MD.name(), Some(*name)),
                Type::MF => assert_eq!(Type::MF.name(), Some(*name)),
                Type::CNAME => assert_eq!(Type::CNAME.name(), Some(*name)),
                Type::SOA => assert_eq!(Type::SOA.name(), Some(*name)),
                Type::MB => assert_eq!(Type::MB.name(), Some(*name)),
                Type::MG => assert_eq!(Type::MG.name(), Some(*name)),
                Type::MR => assert_eq!(Type::MR.name(), Some(*name)),
                Type::NULL => assert_eq!(Type::NULL.name(), Some(*name)),
                Type::WKS => assert_eq!(Type::WKS.name(), Some(*name)),
                Type::PTR => assert_eq!(Type::PTR.name(), Some(*name)),
                Type::HINFO => assert_eq!(Type::HINFO.name(), Some(*name)),
                Type::MINFO => assert_eq!(Type::MINFO.name(), Some(*name)),
                Type::MX => assert_eq!(Type::MX.name(), Some(*name)),
                Type::TXT => assert_eq!(Type::TXT.name(), Some(*name)),
                Type::AAAA => assert_eq!(Type::AAAA.name(), Some(*name)),
                Type::SRV => assert_eq!(Type::SRV.name(), Some(*name)),
                Type::OPT => assert_eq!(Type::OPT.name(), Some(*name)),
                Type::AXFR => assert_eq!(Type::AXFR.name(), Some(*name)),
                Type::MAILB => assert_eq!(Type::MAILB.name(), Some(*name)),
                Type::MAILA => assert_eq!(Type::MAILA.name(), Some(*name)),
                Type::ANY => assert_eq!(Type::ANY.name(), Some(*name)),
                Type::CAA => assert_eq!(Type::CAA.name(), Some(*name)),
                Type::SPF => assert_eq!(Type::SPF.name(), Some(*name)),
                Type::DS => assert_eq!(Type::DS.name(), Some(*name)),
                Type::SSHFP => assert_eq!(Type::SSHFP.name(), Some(*name)),
                Type::TLSA => assert_eq!(Type::TLSA.name(), Some(*name)),
                Type::NAPTR => assert_eq!(Type::NAPTR.name(), Some(*name)),
                Type::SVCB => assert_eq!(Type::SVCB.name(), Some(*name)),
                Type::HTTPS => assert_eq!(Type::HTTPS.name(), Some(*name)),
                Type::DNSKEY => assert_eq!(Type::DNSKEY.name(), Some(*name)),
                Type::RRSIG => assert_eq!(Type::RRSIG.name(), Some(*name)),
                Type::NSEC => assert_eq!(Type::NSEC.name(), Some(*name)),
                Type::NSEC3 => assert_eq!(Type::NSEC3.name(), Some(*name)),
                Type::NSEC3PARAM => assert_eq!(Type::NSEC3PARAM.name(), Some(*name)),
                Type::CDS => assert_eq!(Type::CDS.name(), Some(*name)),
                Type::CDNSKEY => assert_eq!(Type::CDNSKEY.name(), Some(*name)),
                Type::RP => assert_eq!(Type::RP.name(), Some(*name)),
                Type::LOC => assert_eq!(Type::LOC.name(), Some(*name)),
                Type::CERT => assert_eq!(Type::CERT.name(), Some(*name)),
                Type::DNAME => assert_eq!(Type::DNAME.name(), Some(*name)),
                Type::IPSECKEY => assert_eq!(Type::IPSECKEY.name(), Some(*name)),
                Type::DHCID => assert_eq!(Type::DHCID.name(), Some(*name)),
                Type::SMIMEA => assert_eq!(Type::SMIMEA.name(), Some(*name)),
                Type::OPENPGPKEY => assert_eq!(Type::OPENPGPKEY.name(), Some(*name)),
                Type::URI => assert_eq!(Type::URI.name(), Some(*name)),
                Type::AFSDB => assert_eq!(Type::AFSDB.name(), Some(*name)),
                Type::NSAP => assert_eq!(Type::NSAP.name(), Some(*name)),
                Type::KEY => assert_eq!(Type::KEY.name(), Some(*name)),
                Type::PX => assert_eq!(Type::PX.name(), Some(*name)),
                Type::GPOS => assert_eq!(Type::GPOS.name(), Some(*name)),
                Type::KX => assert_eq!(Type::KX.name(), Some(*name)),
                Type::APL => assert_eq!(Type::APL.name(), Some(*name)),
                Type::CSYNC => assert_eq!(Type::CSYNC.name(), Some(*name)),
                Type::ZONEMD => assert_eq!(Type::ZONEMD.name(), Some(*name)),
                Type::HIP => assert_eq!(Type::HIP.name(), Some(*name)),
                Type::DSYNC => assert_eq!(Type::DSYNC.name(), Some(*name)),
                Type::NID => assert_eq!(Type::NID.name(), Some(*name)),
                Type::L32 => assert_eq!(Type::L32.name(), Some(*name)),
                Type::L64 => assert_eq!(Type::L64.name(), Some(*name)),
                Type::LP => assert_eq!(Type::LP.name(), Some(*name)),
                Type::EUI48 => assert_eq!(Type::EUI48.name(), Some(*name)),
                Type::EUI64 => assert_eq!(Type::EUI64.name(), Some(*name)),
                Type::RESINFO => assert_eq!(Type::RESINFO.name(), Some(*name)),
                Type::NXNAME => assert_eq!(Type::NXNAME.name(), Some(*name)),
                Type::TKEY => assert_eq!(Type::TKEY.name(), Some(*name)),
                Type::TSIG => assert_eq!(Type::TSIG.name(), Some(*name)),
                Type::IXFR => assert_eq!(Type::IXFR.name(), Some(*name)),
                Type::UINFO => assert_eq!(Type::UINFO.name(), Some(*name)),
                Type::UID => assert_eq!(Type::UID.name(), Some(*name)),
                Type::GID => assert_eq!(Type::GID.name(), Some(*name)),
                Type::UNSPEC => assert_eq!(Type::UNSPEC.name(), Some(*name)),
                Type::X25 => assert_eq!(Type::X25.name(), Some(*name)),
                Type::ISDN => assert_eq!(Type::ISDN.name(), Some(*name)),
                Type::RT => assert_eq!(Type::RT.name(), Some(*name)),
                Type::NSAP_PTR => assert_eq!(Type::NSAP_PTR.name(), Some(*name)),
                Type::SIG => assert_eq!(Type::SIG.name(), Some(*name)),
                Type::NXT => assert_eq!(Type::NXT.name(), Some(*name)),
                Type::A6 => assert_eq!(Type::A6.name(), Some(*name)),
                Type::AMTRELAY => assert_eq!(Type::AMTRELAY.name(), Some(*name)),
                Type::HHIT => assert_eq!(Type::HHIT.name(), Some(*name)),
                Type::BRID => assert_eq!(Type::BRID.name(), Some(*name)),
                Type::EID => assert_eq!(Type::EID.name(), Some(*name)),
                Type::NIMLOC => assert_eq!(Type::NIMLOC.name(), Some(*name)),
                Type::ATMA => assert_eq!(Type::ATMA.name(), Some(*name)),
                Type::SINK => assert_eq!(Type::SINK.name(), Some(*name)),
                Type::NINFO => assert_eq!(Type::NINFO.name(), Some(*name)),
                Type::AVC => assert_eq!(Type::AVC.name(), Some(*name)),
                Type::WALLET => assert_eq!(Type::WALLET.name(), Some(*name)),
                Type::RKEY => assert_eq!(Type::RKEY.name(), Some(*name)),
                Type::TALINK => assert_eq!(Type::TALINK.name(), Some(*name)),
                Type::DOA => assert_eq!(Type::DOA.name(), Some(*name)),
                _ => {
                    assert_eq!("", *name);
                    assert_eq!(type_.name(), None);
                }
            }
        }

        // values past the table
        assert_eq!(Type::from(NAMES.len() as u16).name(), None);
        assert_eq!(Type::from(u16::MAX).name(), None);
    }

    #[test]
    fn test_from_name() {
        assert_eq!(Type::from_name("A").unwrap(), Type::A);
        assert_eq!(Type::from_name("NS").unwrap(), Type::NS);
        assert_eq!(Type::from_name("MD").unwrap(), Type::MD);
        assert_eq!(Type::from_name("MF").unwrap(), Type::MF);
        assert_eq!(Type::from_name("CNAME").unwrap(), Type::CNAME);
        assert_eq!(Type::from_name("SOA").unwrap(), Type::SOA);
        assert_eq!(Type::from_name("MB").unwrap(), Type::MB);
        assert_eq!(Type::from_name("MG").unwrap(), Type::MG);
        assert_eq!(Type::from_name("MR").unwrap(), Type::MR);
        assert_eq!(Type::from_name("NULL").unwrap(), Type::NULL);
        assert_eq!(Type::from_name("WKS").unwrap(), Type::WKS);
        assert_eq!(Type::from_name("PTR").unwrap(), Type::PTR);
        assert_eq!(Type::from_name("HINFO").unwrap(), Type::HINFO);
        assert_eq!(Type::from_name("MINFO").unwrap(), Type::MINFO);
        assert_eq!(Type::from_name("MX").unwrap(), Type::MX);
        assert_eq!(Type::from_name("TXT").unwrap(), Type::TXT);
        assert_eq!(Type::from_name("AAAA").unwrap(), Type::AAAA);
        assert_eq!(Type::from_name("SRV").unwrap(), Type::SRV);
        assert_eq!(Type::from_name("OPT").unwrap(), Type::OPT);
        assert_eq!(Type::from_name("AXFR").unwrap(), Type::AXFR);
        assert_eq!(Type::from_name("MAILB").unwrap(), Type::MAILB);
        assert_eq!(Type::from_name("MAILA").unwrap(), Type::MAILA);
        assert_eq!(Type::from_name("ANY").unwrap(), Type::ANY);
        assert_eq!(Type::from_name("CAA").unwrap(), Type::CAA);
        assert!(Type::from_name("caa").is_err());
        assert_eq!(Type::from_name("SPF").unwrap(), Type::SPF);
        assert!(Type::from_name("spf").is_err());
        assert_eq!(Type::from_name("DS").unwrap(), Type::DS);
        assert!(Type::from_name("ds").is_err());
        assert_eq!(Type::from_name("SSHFP").unwrap(), Type::SSHFP);
        assert!(Type::from_name("sshfp").is_err());
        assert_eq!(Type::from_name("TLSA").unwrap(), Type::TLSA);
        assert!(Type::from_name("tlsa").is_err());
        assert_eq!(Type::from_name("NAPTR").unwrap(), Type::NAPTR);
        assert!(Type::from_name("naptr").is_err());
        assert_eq!(Type::from_name("SVCB").unwrap(), Type::SVCB);
        assert!(Type::from_name("svcb").is_err());
        assert_eq!(Type::from_name("HTTPS").unwrap(), Type::HTTPS);
        assert!(Type::from_name("https").is_err());
        assert_eq!(Type::from_name("DNSKEY").unwrap(), Type::DNSKEY);
        assert!(Type::from_name("dnskey").is_err());
        assert_eq!(Type::from_name("RRSIG").unwrap(), Type::RRSIG);
        assert!(Type::from_name("rrsig").is_err());
        assert_eq!(Type::from_name("NSEC").unwrap(), Type::NSEC);
        assert!(Type::from_name("nsec").is_err());
        assert_eq!(Type::from_name("NSEC3").unwrap(), Type::NSEC3);
        assert!(Type::from_name("nsec3").is_err());
        assert_eq!(Type::from_name("NSEC3PARAM").unwrap(), Type::NSEC3PARAM);
        assert!(Type::from_name("nsec3param").is_err());
        assert_eq!(Type::from_name("CDS").unwrap(), Type::CDS);
        assert!(Type::from_name("cds").is_err());
        assert_eq!(Type::from_name("CDNSKEY").unwrap(), Type::CDNSKEY);
        assert!(Type::from_name("cdnskey").is_err());
        assert_eq!(Type::from_name("RP").unwrap(), Type::RP);
        assert!(Type::from_name("rp").is_err());
        assert_eq!(Type::from_name("LOC").unwrap(), Type::LOC);
        assert!(Type::from_name("loc").is_err());
        assert_eq!(Type::from_name("CERT").unwrap(), Type::CERT);
        assert!(Type::from_name("cert").is_err());
        assert_eq!(Type::from_name("DNAME").unwrap(), Type::DNAME);
        assert!(Type::from_name("dname").is_err());
        assert_eq!(Type::from_name("IPSECKEY").unwrap(), Type::IPSECKEY);
        assert!(Type::from_name("ipseckey").is_err());
        assert_eq!(Type::from_name("DHCID").unwrap(), Type::DHCID);
        assert!(Type::from_name("dhcid").is_err());
        assert_eq!(Type::from_name("SMIMEA").unwrap(), Type::SMIMEA);
        assert!(Type::from_name("smimea").is_err());
        assert_eq!(Type::from_name("OPENPGPKEY").unwrap(), Type::OPENPGPKEY);
        assert!(Type::from_name("openpgpkey").is_err());
        assert_eq!(Type::from_name("URI").unwrap(), Type::URI);
        assert!(Type::from_name("uri").is_err());
        assert_eq!(Type::from_name("AFSDB").unwrap(), Type::AFSDB);
        assert!(Type::from_name("afsdb").is_err());
        assert_eq!(Type::from_name("NSAP").unwrap(), Type::NSAP);
        assert!(Type::from_name("nsap").is_err());
        assert_eq!(Type::from_name("KEY").unwrap(), Type::KEY);
        assert!(Type::from_name("key").is_err());
        assert_eq!(Type::from_name("PX").unwrap(), Type::PX);
        assert!(Type::from_name("px").is_err());
        assert_eq!(Type::from_name("GPOS").unwrap(), Type::GPOS);
        assert!(Type::from_name("gpos").is_err());
        assert_eq!(Type::from_name("KX").unwrap(), Type::KX);
        assert!(Type::from_name("kx").is_err());
        assert_eq!(Type::from_name("APL").unwrap(), Type::APL);
        assert!(Type::from_name("apl").is_err());
        assert_eq!(Type::from_name("CSYNC").unwrap(), Type::CSYNC);
        assert!(Type::from_name("csync").is_err());
        assert_eq!(Type::from_name("ZONEMD").unwrap(), Type::ZONEMD);
        assert!(Type::from_name("zonemd").is_err());
        assert_eq!(Type::from_name("HIP").unwrap(), Type::HIP);
        assert!(Type::from_name("hip").is_err());
        assert_eq!(Type::from_name("DSYNC").unwrap(), Type::DSYNC);
        assert!(Type::from_name("dsync").is_err());
        assert_eq!(Type::from_name("NID").unwrap(), Type::NID);
        assert!(Type::from_name("nid").is_err());
        assert_eq!(Type::from_name("L32").unwrap(), Type::L32);
        assert!(Type::from_name("l32").is_err());
        assert_eq!(Type::from_name("L64").unwrap(), Type::L64);
        assert!(Type::from_name("l64").is_err());
        assert_eq!(Type::from_name("LP").unwrap(), Type::LP);
        assert!(Type::from_name("lp").is_err());
        assert_eq!(Type::from_name("EUI48").unwrap(), Type::EUI48);
        assert!(Type::from_name("eui48").is_err());
        assert_eq!(Type::from_name("EUI64").unwrap(), Type::EUI64);
        assert!(Type::from_name("eui64").is_err());
        assert_eq!(Type::from_name("RESINFO").unwrap(), Type::RESINFO);
        assert!(Type::from_name("resinfo").is_err());
        assert_eq!(Type::from_name("NXNAME").unwrap(), Type::NXNAME);
        assert!(Type::from_name("nxname").is_err());
        assert_eq!(Type::from_name("TKEY").unwrap(), Type::TKEY);
        assert!(Type::from_name("tkey").is_err());
        assert_eq!(Type::from_name("TSIG").unwrap(), Type::TSIG);
        assert!(Type::from_name("tsig").is_err());
        assert_eq!(Type::from_name("IXFR").unwrap(), Type::IXFR);
        assert!(Type::from_name("ixfr").is_err());
        assert_eq!(Type::from_name("UINFO").unwrap(), Type::UINFO);
        assert!(Type::from_name("uinfo").is_err());
        assert_eq!(Type::from_name("UID").unwrap(), Type::UID);
        assert!(Type::from_name("uid").is_err());
        assert_eq!(Type::from_name("GID").unwrap(), Type::GID);
        assert!(Type::from_name("gid").is_err());
        assert_eq!(Type::from_name("UNSPEC").unwrap(), Type::UNSPEC);
        assert!(Type::from_name("unspec").is_err());
        assert_eq!(Type::from_name("X25").unwrap(), Type::X25);
        assert!(Type::from_name("x25").is_err());
        assert_eq!(Type::from_name("ISDN").unwrap(), Type::ISDN);
        assert!(Type::from_name("isdn").is_err());
        assert_eq!(Type::from_name("RT").unwrap(), Type::RT);
        assert!(Type::from_name("rt").is_err());
        assert_eq!(Type::from_name("NSAP-PTR").unwrap(), Type::NSAP_PTR);
        assert!(Type::from_name("nsap-ptr").is_err());
        assert_eq!(Type::from_name("SIG").unwrap(), Type::SIG);
        assert!(Type::from_name("sig").is_err());
        assert_eq!(Type::from_name("NXT").unwrap(), Type::NXT);
        assert!(Type::from_name("nxt").is_err());
        assert_eq!(Type::from_name("A6").unwrap(), Type::A6);
        assert!(Type::from_name("a6").is_err());
        assert_eq!(Type::from_name("AMTRELAY").unwrap(), Type::AMTRELAY);
        assert!(Type::from_name("amtrelay").is_err());
        assert_eq!(Type::from_name("HHIT").unwrap(), Type::HHIT);
        assert!(Type::from_name("hhit").is_err());
        assert_eq!(Type::from_name("BRID").unwrap(), Type::BRID);
        assert!(Type::from_name("brid").is_err());
        assert_eq!(Type::from_name("DLV").unwrap(), Type::DLV);
        assert!(Type::from_name("dlv").is_err());
        assert_eq!(Type::from_name("EID").unwrap(), Type::EID);
        assert!(Type::from_name("eid").is_err());
        assert_eq!(Type::from_name("NIMLOC").unwrap(), Type::NIMLOC);
        assert!(Type::from_name("nimloc").is_err());
        assert_eq!(Type::from_name("ATMA").unwrap(), Type::ATMA);
        assert!(Type::from_name("atma").is_err());
        assert_eq!(Type::from_name("SINK").unwrap(), Type::SINK);
        assert!(Type::from_name("sink").is_err());
        assert_eq!(Type::from_name("NINFO").unwrap(), Type::NINFO);
        assert!(Type::from_name("ninfo").is_err());
        assert_eq!(Type::from_name("AVC").unwrap(), Type::AVC);
        assert!(Type::from_name("avc").is_err());
        assert_eq!(Type::from_name("WALLET").unwrap(), Type::WALLET);
        assert!(Type::from_name("wallet").is_err());
        assert_eq!(Type::from_name("RKEY").unwrap(), Type::RKEY);
        assert!(Type::from_name("rkey").is_err());
        assert_eq!(Type::from_name("TALINK").unwrap(), Type::TALINK);
        assert!(Type::from_name("talink").is_err());
        assert_eq!(Type::from_name("DOA").unwrap(), Type::DOA);
        assert!(Type::from_name("doa").is_err());
        assert_eq!(Type::from_name("TA").unwrap(), Type::TA);
        assert!(Type::from_name("ta").is_err());

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(Type::from_name(name).unwrap(), Type::from(i as u16));
                assert!(Type::from_name(&name.to_lowercase()).is_err());
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_from_str() {
        assert_eq!(Type::from_str("A").unwrap(), Type::A);
        assert_eq!(Type::from_str("NS").unwrap(), Type::NS);
        assert_eq!(Type::from_str("MD").unwrap(), Type::MD);
        assert_eq!(Type::from_str("MF").unwrap(), Type::MF);
        assert_eq!(Type::from_str("CNAME").unwrap(), Type::CNAME);
        assert_eq!(Type::from_str("SOA").unwrap(), Type::SOA);
        assert_eq!(Type::from_str("MB").unwrap(), Type::MB);
        assert_eq!(Type::from_str("MG").unwrap(), Type::MG);
        assert_eq!(Type::from_str("MR").unwrap(), Type::MR);
        assert_eq!(Type::from_str("NULL").unwrap(), Type::NULL);
        assert_eq!(Type::from_str("WKS").unwrap(), Type::WKS);
        assert_eq!(Type::from_str("PTR").unwrap(), Type::PTR);
        assert_eq!(Type::from_str("HINFO").unwrap(), Type::HINFO);
        assert_eq!(Type::from_str("MINFO").unwrap(), Type::MINFO);
        assert_eq!(Type::from_str("MX").unwrap(), Type::MX);
        assert_eq!(Type::from_str("TXT").unwrap(), Type::TXT);
        assert_eq!(Type::from_str("AAAA").unwrap(), Type::AAAA);
        assert_eq!(Type::from_str("SRV").unwrap(), Type::SRV);
        assert_eq!(Type::from_str("OPT").unwrap(), Type::OPT);
        assert_eq!(Type::from_str("AXFR").unwrap(), Type::AXFR);
        assert_eq!(Type::from_str("MAILB").unwrap(), Type::MAILB);
        assert_eq!(Type::from_str("MAILA").unwrap(), Type::MAILA);
        assert_eq!(Type::from_str("ANY").unwrap(), Type::ANY);
        assert_eq!(Type::from_str("CAA").unwrap(), Type::CAA);
        assert_eq!(Type::from_str("TYPE257").unwrap(), Type::CAA);
        assert_eq!(Type::from_str("SPF").unwrap(), Type::SPF);
        assert_eq!(Type::from_str("TYPE99").unwrap(), Type::SPF);
        assert_eq!(Type::from_str("DS").unwrap(), Type::DS);
        assert_eq!(Type::from_str("TYPE43").unwrap(), Type::DS);
        assert_eq!(Type::from_str("SSHFP").unwrap(), Type::SSHFP);
        assert_eq!(Type::from_str("TYPE44").unwrap(), Type::SSHFP);
        assert_eq!(Type::from_str("TLSA").unwrap(), Type::TLSA);
        assert_eq!(Type::from_str("TYPE52").unwrap(), Type::TLSA);
        assert_eq!(Type::from_str("NAPTR").unwrap(), Type::NAPTR);
        assert_eq!(Type::from_str("TYPE35").unwrap(), Type::NAPTR);
        assert_eq!(Type::from_str("SVCB").unwrap(), Type::SVCB);
        assert_eq!(Type::from_str("TYPE64").unwrap(), Type::SVCB);
        assert_eq!(Type::from_str("HTTPS").unwrap(), Type::HTTPS);
        assert_eq!(Type::from_str("TYPE65").unwrap(), Type::HTTPS);
        assert_eq!(Type::from_str("DNSKEY").unwrap(), Type::DNSKEY);
        assert_eq!(Type::from_str("TYPE48").unwrap(), Type::DNSKEY);
        assert_eq!(Type::from_str("RRSIG").unwrap(), Type::RRSIG);
        assert_eq!(Type::from_str("TYPE46").unwrap(), Type::RRSIG);
        assert_eq!(Type::from_str("NSEC").unwrap(), Type::NSEC);
        assert_eq!(Type::from_str("TYPE47").unwrap(), Type::NSEC);
        assert_eq!(Type::from_str("NSEC3").unwrap(), Type::NSEC3);
        assert_eq!(Type::from_str("TYPE50").unwrap(), Type::NSEC3);
        assert_eq!(Type::from_str("NSEC3PARAM").unwrap(), Type::NSEC3PARAM);
        assert_eq!(Type::from_str("TYPE51").unwrap(), Type::NSEC3PARAM);
        assert_eq!(Type::from_str("CDS").unwrap(), Type::CDS);
        assert_eq!(Type::from_str("TYPE59").unwrap(), Type::CDS);
        assert_eq!(Type::from_str("CDNSKEY").unwrap(), Type::CDNSKEY);
        assert_eq!(Type::from_str("TYPE60").unwrap(), Type::CDNSKEY);
        assert_eq!(Type::from_str("RP").unwrap(), Type::RP);
        assert_eq!(Type::from_str("TYPE17").unwrap(), Type::RP);
        assert_eq!(Type::from_str("LOC").unwrap(), Type::LOC);
        assert_eq!(Type::from_str("TYPE29").unwrap(), Type::LOC);
        assert_eq!(Type::from_str("CERT").unwrap(), Type::CERT);
        assert_eq!(Type::from_str("TYPE37").unwrap(), Type::CERT);
        assert_eq!(Type::from_str("DNAME").unwrap(), Type::DNAME);
        assert_eq!(Type::from_str("TYPE39").unwrap(), Type::DNAME);
        assert_eq!(Type::from_str("IPSECKEY").unwrap(), Type::IPSECKEY);
        assert_eq!(Type::from_str("TYPE45").unwrap(), Type::IPSECKEY);
        assert_eq!(Type::from_str("DHCID").unwrap(), Type::DHCID);
        assert_eq!(Type::from_str("TYPE49").unwrap(), Type::DHCID);
        assert_eq!(Type::from_str("SMIMEA").unwrap(), Type::SMIMEA);
        assert_eq!(Type::from_str("TYPE53").unwrap(), Type::SMIMEA);
        assert_eq!(Type::from_str("OPENPGPKEY").unwrap(), Type::OPENPGPKEY);
        assert_eq!(Type::from_str("TYPE61").unwrap(), Type::OPENPGPKEY);
        assert_eq!(Type::from_str("URI").unwrap(), Type::URI);
        assert_eq!(Type::from_str("TYPE256").unwrap(), Type::URI);
        assert_eq!(Type::from_str("AFSDB").unwrap(), Type::AFSDB);
        assert_eq!(Type::from_str("TYPE18").unwrap(), Type::AFSDB);
        assert_eq!(Type::from_str("NSAP").unwrap(), Type::NSAP);
        assert_eq!(Type::from_str("TYPE22").unwrap(), Type::NSAP);
        assert_eq!(Type::from_str("KEY").unwrap(), Type::KEY);
        assert_eq!(Type::from_str("TYPE25").unwrap(), Type::KEY);
        assert_eq!(Type::from_str("PX").unwrap(), Type::PX);
        assert_eq!(Type::from_str("TYPE26").unwrap(), Type::PX);
        assert_eq!(Type::from_str("GPOS").unwrap(), Type::GPOS);
        assert_eq!(Type::from_str("TYPE27").unwrap(), Type::GPOS);
        assert_eq!(Type::from_str("KX").unwrap(), Type::KX);
        assert_eq!(Type::from_str("TYPE36").unwrap(), Type::KX);
        assert_eq!(Type::from_str("APL").unwrap(), Type::APL);
        assert_eq!(Type::from_str("TYPE42").unwrap(), Type::APL);
        assert_eq!(Type::from_str("CSYNC").unwrap(), Type::CSYNC);
        assert_eq!(Type::from_str("TYPE62").unwrap(), Type::CSYNC);
        assert_eq!(Type::from_str("ZONEMD").unwrap(), Type::ZONEMD);
        assert_eq!(Type::from_str("TYPE63").unwrap(), Type::ZONEMD);
        assert_eq!(Type::from_str("HIP").unwrap(), Type::HIP);
        assert_eq!(Type::from_str("TYPE55").unwrap(), Type::HIP);
        assert_eq!(Type::from_str("DSYNC").unwrap(), Type::DSYNC);
        assert_eq!(Type::from_str("TYPE66").unwrap(), Type::DSYNC);
        assert_eq!(Type::from_str("NID").unwrap(), Type::NID);
        assert_eq!(Type::from_str("TYPE104").unwrap(), Type::NID);
        assert_eq!(Type::from_str("L32").unwrap(), Type::L32);
        assert_eq!(Type::from_str("TYPE105").unwrap(), Type::L32);
        assert_eq!(Type::from_str("L64").unwrap(), Type::L64);
        assert_eq!(Type::from_str("TYPE106").unwrap(), Type::L64);
        assert_eq!(Type::from_str("LP").unwrap(), Type::LP);
        assert_eq!(Type::from_str("TYPE107").unwrap(), Type::LP);
        assert_eq!(Type::from_str("EUI48").unwrap(), Type::EUI48);
        assert_eq!(Type::from_str("TYPE108").unwrap(), Type::EUI48);
        assert_eq!(Type::from_str("EUI64").unwrap(), Type::EUI64);
        assert_eq!(Type::from_str("TYPE109").unwrap(), Type::EUI64);
        assert_eq!(Type::from_str("RESINFO").unwrap(), Type::RESINFO);
        assert_eq!(Type::from_str("TYPE261").unwrap(), Type::RESINFO);
        assert_eq!(Type::from_str("NXNAME").unwrap(), Type::NXNAME);
        assert_eq!(Type::from_str("TYPE128").unwrap(), Type::NXNAME);
        assert_eq!(Type::from_str("TKEY").unwrap(), Type::TKEY);
        assert_eq!(Type::from_str("TYPE249").unwrap(), Type::TKEY);
        assert_eq!(Type::from_str("TSIG").unwrap(), Type::TSIG);
        assert_eq!(Type::from_str("TYPE250").unwrap(), Type::TSIG);
        assert_eq!(Type::from_str("IXFR").unwrap(), Type::IXFR);
        assert_eq!(Type::from_str("TYPE251").unwrap(), Type::IXFR);
        assert_eq!(Type::from_str("UINFO").unwrap(), Type::UINFO);
        assert_eq!(Type::from_str("TYPE100").unwrap(), Type::UINFO);
        assert_eq!(Type::from_str("UID").unwrap(), Type::UID);
        assert_eq!(Type::from_str("TYPE101").unwrap(), Type::UID);
        assert_eq!(Type::from_str("GID").unwrap(), Type::GID);
        assert_eq!(Type::from_str("TYPE102").unwrap(), Type::GID);
        assert_eq!(Type::from_str("UNSPEC").unwrap(), Type::UNSPEC);
        assert_eq!(Type::from_str("TYPE103").unwrap(), Type::UNSPEC);
        assert_eq!(Type::from_str("X25").unwrap(), Type::X25);
        assert_eq!(Type::from_str("TYPE19").unwrap(), Type::X25);
        assert_eq!(Type::from_str("ISDN").unwrap(), Type::ISDN);
        assert_eq!(Type::from_str("TYPE20").unwrap(), Type::ISDN);
        assert_eq!(Type::from_str("RT").unwrap(), Type::RT);
        assert_eq!(Type::from_str("TYPE21").unwrap(), Type::RT);
        assert_eq!(Type::from_str("NSAP-PTR").unwrap(), Type::NSAP_PTR);
        assert_eq!(Type::from_str("TYPE23").unwrap(), Type::NSAP_PTR);
        assert_eq!(Type::from_str("SIG").unwrap(), Type::SIG);
        assert_eq!(Type::from_str("TYPE24").unwrap(), Type::SIG);
        assert_eq!(Type::from_str("NXT").unwrap(), Type::NXT);
        assert_eq!(Type::from_str("TYPE30").unwrap(), Type::NXT);
        assert_eq!(Type::from_str("A6").unwrap(), Type::A6);
        assert_eq!(Type::from_str("TYPE38").unwrap(), Type::A6);
        assert_eq!(Type::from_str("AMTRELAY").unwrap(), Type::AMTRELAY);
        assert_eq!(Type::from_str("TYPE260").unwrap(), Type::AMTRELAY);
        assert_eq!(Type::from_str("HHIT").unwrap(), Type::HHIT);
        assert_eq!(Type::from_str("TYPE67").unwrap(), Type::HHIT);
        assert_eq!(Type::from_str("BRID").unwrap(), Type::BRID);
        assert_eq!(Type::from_str("TYPE68").unwrap(), Type::BRID);
        assert_eq!(Type::from_str("DLV").unwrap(), Type::DLV);
        assert_eq!(Type::from_str("TYPE32769").unwrap(), Type::DLV);
        assert_eq!(Type::from_str("EID").unwrap(), Type::EID);
        assert_eq!(Type::from_str("TYPE31").unwrap(), Type::EID);
        assert_eq!(Type::from_str("NIMLOC").unwrap(), Type::NIMLOC);
        assert_eq!(Type::from_str("TYPE32").unwrap(), Type::NIMLOC);
        assert_eq!(Type::from_str("ATMA").unwrap(), Type::ATMA);
        assert_eq!(Type::from_str("TYPE34").unwrap(), Type::ATMA);
        assert_eq!(Type::from_str("SINK").unwrap(), Type::SINK);
        assert_eq!(Type::from_str("TYPE40").unwrap(), Type::SINK);
        assert_eq!(Type::from_str("NINFO").unwrap(), Type::NINFO);
        assert_eq!(Type::from_str("TYPE56").unwrap(), Type::NINFO);
        assert_eq!(Type::from_str("AVC").unwrap(), Type::AVC);
        assert_eq!(Type::from_str("TYPE258").unwrap(), Type::AVC);
        assert_eq!(Type::from_str("WALLET").unwrap(), Type::WALLET);
        assert_eq!(Type::from_str("TYPE262").unwrap(), Type::WALLET);
        assert_eq!(Type::from_str("RKEY").unwrap(), Type::RKEY);
        assert_eq!(Type::from_str("TYPE57").unwrap(), Type::RKEY);
        assert_eq!(Type::from_str("TALINK").unwrap(), Type::TALINK);
        assert_eq!(Type::from_str("TYPE58").unwrap(), Type::TALINK);
        assert_eq!(Type::from_str("DOA").unwrap(), Type::DOA);
        assert_eq!(Type::from_str("TYPE259").unwrap(), Type::DOA);
        assert_eq!(Type::from_str("TA").unwrap(), Type::TA);
        assert_eq!(Type::from_str("TYPE32768").unwrap(), Type::TA);

        for (i, name) in NAMES.iter().enumerate() {
            if !name.is_empty() {
                assert_eq!(Type::from_str(name).unwrap(), Type::from(i as u16));
                assert!(Type::from_str(&name.to_lowercase()).is_err());
            }
        }

        for i in 0..=u16::MAX {
            let s = format!("TYPE{i}");
            assert_eq!(Type::from_str(&s).unwrap(), Type::from(i));
            assert!(Type::from_str(&s.to_lowercase()).is_err());
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_is_defined() {
        assert!(Type::A.is_defined());
        assert!(Type::NS.is_defined());
        assert!(Type::MD.is_defined());
        assert!(Type::MF.is_defined());
        assert!(Type::CNAME.is_defined());
        assert!(Type::SOA.is_defined());
        assert!(Type::MB.is_defined());
        assert!(Type::MG.is_defined());
        assert!(Type::MR.is_defined());
        assert!(Type::NULL.is_defined());
        assert!(Type::WKS.is_defined());
        assert!(Type::PTR.is_defined());
        assert!(Type::HINFO.is_defined());
        assert!(Type::MINFO.is_defined());
        assert!(Type::MX.is_defined());
        assert!(Type::TXT.is_defined());
        assert!(Type::AAAA.is_defined());
        assert!(Type::SRV.is_defined());
        assert!(Type::OPT.is_defined());
        assert!(Type::AXFR.is_defined());
        assert!(Type::MAILB.is_defined());
        assert!(Type::MAILA.is_defined());
        assert!(Type::ANY.is_defined());
        assert!(Type::CAA.is_defined());
        assert!(Type::AMTRELAY.is_defined());
        assert!(Type::AVC.is_defined());
        assert!(Type::DOA.is_defined());
        assert!(Type::SPF.is_defined());
        assert!(!Type::from(98).is_defined());
        assert!(Type::UINFO.is_defined());
        assert!(Type::UID.is_defined());
        assert!(Type::GID.is_defined());
        assert!(Type::UNSPEC.is_defined());
        assert!(Type::DS.is_defined());
        assert!(Type::SSHFP.is_defined());
        assert!(Type::TLSA.is_defined());
        assert!(Type::NAPTR.is_defined());
        assert!(Type::ATMA.is_defined());
        assert!(Type::SVCB.is_defined());
        assert!(Type::HTTPS.is_defined());
        assert!(Type::DNSKEY.is_defined());
        assert!(Type::RRSIG.is_defined());
        assert!(Type::NSEC.is_defined());
        assert!(Type::NSEC3.is_defined());
        assert!(Type::NSEC3PARAM.is_defined());
        assert!(Type::CDS.is_defined());
        assert!(Type::TALINK.is_defined());
        assert!(Type::CDNSKEY.is_defined());
        assert!(Type::RP.is_defined());
        assert!(Type::LOC.is_defined());
        assert!(Type::NXT.is_defined());
        assert!(Type::EID.is_defined());
        assert!(Type::NIMLOC.is_defined());
        assert!(Type::CERT.is_defined());
        assert!(Type::A6.is_defined());
        assert!(Type::DNAME.is_defined());
        assert!(Type::SINK.is_defined());
        assert!(Type::IPSECKEY.is_defined());
        assert!(Type::DHCID.is_defined());
        assert!(Type::SMIMEA.is_defined());
        assert!(!Type::from(54).is_defined());
        assert!(Type::OPENPGPKEY.is_defined());
        assert!(Type::URI.is_defined());
        assert!(Type::AFSDB.is_defined());
        assert!(Type::X25.is_defined());
        assert!(Type::ISDN.is_defined());
        assert!(Type::RT.is_defined());
        assert!(Type::NSAP.is_defined());
        assert!(Type::NSAP_PTR.is_defined());
        assert!(Type::KEY.is_defined());
        assert!(Type::SIG.is_defined());
        assert!(Type::PX.is_defined());
        assert!(Type::GPOS.is_defined());
        assert!(Type::KX.is_defined());
        assert!(Type::APL.is_defined());
        assert!(Type::CSYNC.is_defined());
        assert!(Type::ZONEMD.is_defined());
        assert!(Type::HIP.is_defined());
        assert!(Type::NINFO.is_defined());
        assert!(Type::RKEY.is_defined());
        assert!(Type::DSYNC.is_defined());
        assert!(Type::HHIT.is_defined());
        assert!(Type::BRID.is_defined());
        assert!(Type::NID.is_defined());
        assert!(Type::L32.is_defined());
        assert!(Type::L64.is_defined());
        assert!(Type::LP.is_defined());
        assert!(Type::EUI48.is_defined());
        assert!(Type::EUI64.is_defined());
        assert!(!Type::from(110).is_defined());
        assert!(Type::RESINFO.is_defined());
        assert!(Type::DLV.is_defined());
        assert!(!Type::from(32770).is_defined());
        assert!(Type::WALLET.is_defined());
        assert!(!Type::from(32767).is_defined());
        assert!(Type::TA.is_defined());
        assert!(!Type::from(263).is_defined());
        assert!(Type::NXNAME.is_defined());
        assert!(!Type::from(129).is_defined());
        assert!(Type::TKEY.is_defined());
        assert!(!Type::from(248).is_defined());
        assert!(Type::TSIG.is_defined());
        assert!(Type::IXFR.is_defined());

        for (i, name) in NAMES.iter().enumerate() {
            assert_eq!(Type::from(i as u16).is_defined(), !name.is_empty());
        }

        for i in 0..=u16::MAX {
            assert_eq!(
                Type::from(i).is_defined(),
                Type::VALUES.iter().any(|v| *v == i),
            );
        }
    }
}
