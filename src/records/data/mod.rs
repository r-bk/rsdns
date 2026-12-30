//! Resource record data.

#[macro_use]
mod macros;

mod rfc1035;
pub use rfc1035::*;

mod rfc1183;
pub use rfc1183::*;

mod rfc1348;
pub use rfc1348::*;

mod rfc1706;
pub use rfc1706::*;

mod rfc1712;
pub use rfc1712::*;

mod rfc1876;
pub use rfc1876::*;

mod rfc2163;
pub use rfc2163::*;

mod rfc2230;
pub use rfc2230::*;

mod rfc2535;
pub use rfc2535::*;

mod rfc2782;
pub use rfc2782::*;

mod rfc2874;
pub use rfc2874::*;

mod rfc3123;
pub use rfc3123::*;

mod rfc3403;
pub use rfc3403::*;

mod rfc3596;
pub use rfc3596::*;

mod rfc4025;
pub use rfc4025::*;

mod rfc4034;
pub use rfc4034::*;

mod rfc4255;
pub use rfc4255::*;

mod rfc4398;
pub use rfc4398::*;

mod rfc4431;
pub use rfc4431::*;

mod rfc4701;
pub use rfc4701::*;

mod rfc5155;
pub use rfc5155::*;

mod rfc6672;
pub use rfc6672::*;

mod rfc6698;
pub use rfc6698::*;

mod rfc6742;
pub use rfc6742::*;

mod rfc6844;
pub use rfc6844::*;

mod rfc7043;
pub use rfc7043::*;

mod rfc7208;
pub use rfc7208::*;

mod rfc7344;
pub use rfc7344::*;

mod rfc7477;
pub use rfc7477::*;

mod rfc7553;
pub use rfc7553::*;

mod rfc7929;
pub use rfc7929::*;

mod rfc8005;
pub use rfc8005::*;

mod rfc8162;
pub use rfc8162::*;

mod rfc8777;
pub use rfc8777::*;

mod rfc8976;
pub use rfc8976::*;

mod rfc9460;
pub use rfc9460::*;

mod rfc9606;
pub use rfc9606::*;

mod rfc9859;
pub use rfc9859::*;

mod rfc9886;
pub use rfc9886::*;

mod atma;
pub use atma::*;

mod avc;
pub use avc::*;

mod doa;
pub use doa::*;

mod nimrod;
pub use nimrod::*;

mod ninfo;
pub use ninfo::*;

mod rkey;
pub use rkey::*;

mod sink;
pub use sink::*;

mod ta;
pub use ta::*;

mod talink;
pub use talink::*;

mod wallet;
pub use wallet::*;

mod rdata;
pub use rdata::*;

/// Enumerates supported resource records' data.
#[derive(Debug, Clone, Ord, PartialOrd, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum RecordData {
    /// A host address (IPv4).
    A(rfc1035::A),
    /// An authoritative name server.
    Ns(rfc1035::Ns),
    /// A mail destination.
    Md(rfc1035::Md),
    /// A mail forwarder.
    Mf(rfc1035::Mf),
    /// The canonical name for an alias.
    Cname(rfc1035::Cname),
    /// Marks the start of a zone of authority.
    Soa(rfc1035::Soa),
    /// A mailbox domain name.
    Mb(rfc1035::Mb),
    /// A mail group member.
    Mg(rfc1035::Mg),
    /// A mail rename domain name.
    Mr(rfc1035::Mr),
    /// The Null record.
    Null(rfc1035::Null),
    /// A well known service description.
    Wks(rfc1035::Wks),
    /// A domain name pointer.
    Ptr(rfc1035::Ptr),
    /// Host information.
    Hinfo(rfc1035::Hinfo),
    /// Mailbox or mail list information.
    Minfo(rfc1035::Minfo),
    /// Mail exchange.
    Mx(rfc1035::Mx),
    /// Text strings.
    Txt(rfc1035::Txt),
    /// Service locator.
    Srv(rfc2782::Srv),
    /// A host address (IPv6)
    Aaaa(rfc3596::Aaaa),
    /// Certification Authority Authorization.
    Caa(rfc6844::Caa),
    /// Sender Policy Framework.
    Spf(rfc7208::Spf),
    /// Delegation signer.
    Ds(rfc4034::Ds),
    /// SSH key fingerprint.
    Sshfp(rfc4255::Sshfp),
    /// TLS certificate association.
    Tlsa(rfc6698::Tlsa),
    /// Naming authority pointer.
    Naptr(rfc3403::Naptr),
    /// Service binding.
    Svcb(rfc9460::Svcb),
    /// HTTPS service binding.
    Https(rfc9460::Https),
    /// DNS public key.
    Dnskey(rfc4034::Dnskey),
    /// Resource record signature.
    Rrsig(rfc4034::Rrsig),
    /// Next secure record.
    Nsec(rfc4034::Nsec),
    /// Hashed next secure record.
    Nsec3(rfc5155::Nsec3),
    /// NSEC3 parameters.
    Nsec3param(rfc5155::Nsec3param),
    /// Child DS.
    Cds(rfc7344::Cds),
    /// Child DNSKEY.
    Cdnskey(rfc7344::Cdnskey),
    /// Responsible person.
    Rp(rfc1183::Rp),
    /// Location information.
    Loc(rfc1876::Loc),
    /// Certificate.
    Cert(rfc4398::Cert),
    /// Subtree redirection.
    Dname(rfc6672::Dname),
    /// IPsec keying material.
    Ipseckey(rfc4025::Ipseckey),
    /// DHCP information.
    Dhcid(rfc4701::Dhcid),
    /// S/MIME certificate association.
    Smimea(rfc8162::Smimea),
    /// OpenPGP public key.
    Openpgpkey(rfc7929::Openpgpkey),
    /// Uniform resource identifier.
    Uri(rfc7553::Uri),
    /// AFS database location.
    Afsdb(rfc1183::Afsdb),
    /// NSAP address.
    Nsap(rfc1706::Nsap),
    /// Security key.
    Key(rfc2535::Key),
    /// X.400 mail mapping information.
    Px(rfc2163::Px),
    /// Geographical position.
    Gpos(rfc1712::Gpos),
    /// Key exchanger.
    Kx(rfc2230::Kx),
    /// Address prefix list.
    Apl(rfc3123::Apl),
    /// Child-to-parent synchronization.
    Csync(rfc7477::Csync),
    /// Message digest over zone data.
    Zonemd(rfc8976::Zonemd),
    /// Host identity.
    Hip(rfc8005::Hip),
    /// Location of a synchronization endpoint.
    Dsync(rfc9859::Dsync),
    /// Node identifier.
    Nid(rfc6742::Nid),
    /// 32-bit locator.
    L32(rfc6742::L32),
    /// 64-bit locator.
    L64(rfc6742::L64),
    /// Locator pointer.
    Lp(rfc6742::Lp),
    /// EUI-48 address.
    Eui48(rfc7043::Eui48),
    /// EUI-64 address.
    Eui64(rfc7043::Eui64),
    /// Resolver information.
    Resinfo(rfc9606::Resinfo),
    /// X.25 PSDN address.
    X25(rfc1183::X25),
    /// ISDN address.
    Isdn(rfc1183::Isdn),
    /// Route through.
    Rt(rfc1183::Rt),
    /// Domain name pointer, NSAP style.
    NsapPtr(rfc1348::NsapPtr),
    /// Security signature.
    Sig(rfc2535::Sig),
    /// Next domain.
    Nxt(rfc2535::Nxt),
    /// IPv6 address, as a suffix and the name of the records that give the prefix.
    A6(rfc2874::A6),
    /// Automatic multicast tunneling relay.
    Amtrelay(rfc8777::Amtrelay),
    /// Hierarchical host identity tag.
    Hhit(rfc9886::Hhit),
    /// UAS broadcast remote identification.
    Brid(rfc9886::Brid),
    /// DNSSEC lookaside validation.
    Dlv(rfc4431::Dlv),
    /// Endpoint identifier.
    Eid(nimrod::Eid),
    /// Nimrod locator.
    Nimloc(nimrod::Nimloc),
    /// ATM address.
    Atma(atma::Atma),
    /// Kitchen sink, data of a structure that its coding names.
    Sink(sink::Sink),
    /// Zone status information.
    Ninfo(ninfo::Ninfo),
    /// Application visibility and control, metadata about an application.
    Avc(avc::Avc),
    /// Public wallet address.
    Wallet(wallet::Wallet),
    /// Resource key, a key that encrypts NAPTR records.
    Rkey(rkey::Rkey),
    /// Trust anchor link, a link of a list of old DNSKEY records.
    Talink(talink::Talink),
    /// Digital object architecture, a digital object or where to get it.
    Doa(doa::Doa),
    /// DNSSEC trust authority.
    Ta(ta::Ta),
}
