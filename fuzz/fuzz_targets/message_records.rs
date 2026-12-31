#![no_main]
use libfuzzer_sys::fuzz_target;
use rsdns::{
    Result,
    message::reader::{MessageIterator, MessageReader, RecordMarker},
    records::{EdnsOption, EdnsOptionCode, Type, data::*, options::*},
};

fuzz_target!(|data: &[u8]| {
    if let Ok(mi) = MessageIterator::new(data) {
        for question in mi.questions() {
            question.ok();
        }
        for record in mi.records() {
            record.ok();
        }
    }
    message_reader(data).ok();
});

fn message_reader(data: &[u8]) -> Result<()> {
    let mut mr = MessageReader::new(data)?;
    mr.header()?;
    while mr.has_questions() {
        mr.question()?;
    }
    while mr.has_records() {
        let header = mr.record_header()?;
        read_record_data(&mut mr, header.marker())?;
    }
    Ok(())
}

fn read_record_data(mr: &mut MessageReader, marker: &RecordMarker) -> Result<()> {
    match marker.rtype() {
        Type::A => mr.record_data::<A>(marker).map(drop),
        Type::NS => mr.record_data::<Ns>(marker).map(drop),
        Type::MD => mr.record_data::<Md>(marker).map(drop),
        Type::MF => mr.record_data::<Mf>(marker).map(drop),
        Type::CNAME => mr.record_data::<Cname>(marker).map(drop),
        Type::SOA => mr.record_data::<Soa>(marker).map(drop),
        Type::MB => mr.record_data::<Mb>(marker).map(drop),
        Type::MG => mr.record_data::<Mg>(marker).map(drop),
        Type::MR => mr.record_data::<Mr>(marker).map(drop),
        Type::NULL => mr.record_data::<Null>(marker).map(drop),
        Type::WKS => mr.record_data::<Wks>(marker).map(drop),
        Type::PTR => mr.record_data::<Ptr>(marker).map(drop),
        Type::HINFO => mr.record_data::<Hinfo>(marker).map(drop),
        Type::MINFO => mr.record_data::<Minfo>(marker).map(drop),
        Type::MX => mr.record_data::<Mx>(marker).map(drop),
        Type::TXT => mr.record_data::<Txt>(marker).map(drop),
        Type::SRV => mr.record_data::<Srv>(marker).map(drop),
        Type::AAAA => mr.record_data::<Aaaa>(marker).map(drop),
        Type::CAA => mr.record_data::<Caa>(marker).map(drop),
        Type::SPF => mr.record_data::<Spf>(marker).map(drop),
        Type::DS => mr.record_data::<Ds>(marker).map(drop),
        Type::SSHFP => mr.record_data::<Sshfp>(marker).map(drop),
        Type::TLSA => mr.record_data::<Tlsa>(marker).map(drop),
        Type::NAPTR => mr.record_data::<Naptr>(marker).map(drop),
        Type::SVCB => mr.record_data::<Svcb>(marker).map(drop),
        Type::HTTPS => mr.record_data::<Https>(marker).map(drop),
        Type::DNSKEY => mr.record_data::<Dnskey>(marker).map(drop),
        Type::RRSIG => mr.record_data::<Rrsig>(marker).map(drop),
        Type::NSEC => mr.record_data::<Nsec>(marker).map(drop),
        Type::NSEC3 => mr.record_data::<Nsec3>(marker).map(drop),
        Type::NSEC3PARAM => mr.record_data::<Nsec3param>(marker).map(drop),
        Type::CDS => mr.record_data::<Cds>(marker).map(drop),
        Type::CDNSKEY => mr.record_data::<Cdnskey>(marker).map(drop),
        Type::RP => mr.record_data::<Rp>(marker).map(drop),
        Type::LOC => mr.record_data::<Loc>(marker).map(drop),
        Type::CERT => mr.record_data::<Cert>(marker).map(drop),
        Type::DNAME => mr.record_data::<Dname>(marker).map(drop),
        Type::IPSECKEY => mr.record_data::<Ipseckey>(marker).map(drop),
        Type::DHCID => mr.record_data::<Dhcid>(marker).map(drop),
        Type::SMIMEA => mr.record_data::<Smimea>(marker).map(drop),
        Type::OPENPGPKEY => mr.record_data::<Openpgpkey>(marker).map(drop),
        Type::URI => mr.record_data::<Uri>(marker).map(drop),
        Type::AFSDB => mr.record_data::<Afsdb>(marker).map(drop),
        Type::NSAP => mr.record_data::<Nsap>(marker).map(drop),
        Type::KEY => mr.record_data::<Key>(marker).map(drop),
        Type::PX => mr.record_data::<Px>(marker).map(drop),
        Type::GPOS => mr.record_data::<Gpos>(marker).map(drop),
        Type::KX => mr.record_data::<Kx>(marker).map(drop),
        Type::APL => mr.record_data::<Apl>(marker).map(drop),
        Type::CSYNC => mr.record_data::<Csync>(marker).map(drop),
        Type::ZONEMD => mr.record_data::<Zonemd>(marker).map(drop),
        Type::HIP => mr.record_data::<Hip>(marker).map(drop),
        Type::DSYNC => mr.record_data::<Dsync>(marker).map(drop),
        Type::NID => mr.record_data::<Nid>(marker).map(drop),
        Type::L32 => mr.record_data::<L32>(marker).map(drop),
        Type::L64 => mr.record_data::<L64>(marker).map(drop),
        Type::LP => mr.record_data::<Lp>(marker).map(drop),
        Type::EUI48 => mr.record_data::<Eui48>(marker).map(drop),
        Type::EUI64 => mr.record_data::<Eui64>(marker).map(drop),
        Type::RESINFO => mr.record_data::<Resinfo>(marker).map(drop),
        Type::X25 => mr.record_data::<X25>(marker).map(drop),
        Type::ISDN => mr.record_data::<Isdn>(marker).map(drop),
        Type::RT => mr.record_data::<Rt>(marker).map(drop),
        Type::NSAP_PTR => mr.record_data::<NsapPtr>(marker).map(drop),
        Type::SIG => mr.record_data::<Sig>(marker).map(drop),
        Type::NXT => mr.record_data::<Nxt>(marker).map(drop),
        Type::A6 => mr.record_data::<A6>(marker).map(drop),
        Type::AMTRELAY => mr.record_data::<Amtrelay>(marker).map(drop),
        Type::HHIT => mr.record_data::<Hhit>(marker).map(drop),
        Type::BRID => mr.record_data::<Brid>(marker).map(drop),
        Type::DLV => mr.record_data::<Dlv>(marker).map(drop),
        Type::EID => mr.record_data::<Eid>(marker).map(drop),
        Type::NIMLOC => mr.record_data::<Nimloc>(marker).map(drop),
        Type::ATMA => mr.record_data::<Atma>(marker).map(drop),
        Type::SINK => mr.record_data::<Sink>(marker).map(drop),
        Type::NINFO => mr.record_data::<Ninfo>(marker).map(drop),
        Type::AVC => mr.record_data::<Avc>(marker).map(drop),
        Type::WALLET => mr.record_data::<Wallet>(marker).map(drop),
        Type::RKEY => mr.record_data::<Rkey>(marker).map(drop),
        Type::TALINK => mr.record_data::<Talink>(marker).map(drop),
        Type::DOA => mr.record_data::<Doa>(marker).map(drop),
        Type::TA => mr.record_data::<Ta>(marker).map(drop),
        Type::OPT => {
            for option in mr.edns_options_at(marker)?.flatten() {
                read_option_data(&option).ok();
            }
            mr.opt_record(marker).map(drop)
        }
        _ => mr.skip_record_data(marker),
    }
}

fn read_option_data(option: &EdnsOption) -> Result<()> {
    match option.code {
        EdnsOptionCode::LLQ => option.data_as::<LongLivedQuery>().map(drop),
        EdnsOptionCode::UPDATE_LEASE => option.data_as::<UpdateLease>().map(drop),
        EdnsOptionCode::EDNS_CLIENT_SUBNET => option.data_as::<ClientSubnet>().map(drop),
        EdnsOptionCode::EDNS_EXPIRE => option.data_as::<Expire>().map(drop),
        EdnsOptionCode::COOKIE => option.data_as::<Cookie>().map(drop),
        EdnsOptionCode::EDNS_TCP_KEEPALIVE => option.data_as::<TcpKeepalive>().map(drop),
        EdnsOptionCode::CHAIN => option.data_as::<Chain>().map(drop),
        EdnsOptionCode::EXTENDED_DNS_ERROR => option.data_as::<ExtendedDnsError>().map(drop),
        EdnsOptionCode::REPORT_CHANNEL => option.data_as::<ReportChannel>().map(drop),
        EdnsOptionCode::ZONEVERSION => option.data_as::<ZoneVersion>().map(drop),
        EdnsOptionCode::MQTYPE_RESPONSE => option.data_as::<MqtypeResponse>().map(drop),
        _ => Ok(()),
    }
}
