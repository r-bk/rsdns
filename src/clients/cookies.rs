use crate::{
    Result,
    message::{RCode, RecordsSection, reader::MessageReader},
    records::{EdnsOptionCode, Type, options::Cookie},
};
use arrayvec::ArrayVec;
use std::{
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

const UNSUPPORTED_PAUSE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Take,
    BadCookie,
    Missing,
    Drop,
}

pub(crate) struct Sent {
    local: IpAddr,
    data: ArrayVec<u8, 40>,
}

impl Sent {
    pub(crate) fn data(&self) -> &[u8] {
        &self.data
    }
}

struct Slot {
    local: IpAddr,
    client: [u8; 8],
    server: ArrayVec<u8, 32>,
}

struct State {
    udp: Slot,
    tcp: Slot,
    pause: Option<Instant>,
}

impl State {
    fn slot(&mut self, udp_local: IpAddr, local: IpAddr) -> &mut Slot {
        if local == udp_local {
            &mut self.udp
        } else {
            &mut self.tcp
        }
    }
}

pub(crate) struct Cookies {
    udp_local: IpAddr,
    state: Mutex<State>,
}

enum ReplyCookie {
    Found(RCode, Result<Cookie>),
    Absent,
    Unreadable,
}

impl Cookies {
    pub(crate) fn new(udp_local: IpAddr) -> Self {
        let slot = || Slot {
            local: udp_local,
            client: [0; 8],
            server: ArrayVec::new(),
        };
        Self {
            udp_local,
            state: Mutex::new(State {
                udp: slot(),
                tcp: slot(),
                pause: None,
            }),
        }
    }

    pub(crate) fn udp_cookie(&self) -> Option<Sent> {
        self.cookie(self.udp_local)
    }

    pub(crate) fn tcp_cookie(&self, local: IpAddr) -> Option<Sent> {
        self.cookie(local)
    }

    fn cookie(&self, local: IpAddr) -> Option<Sent> {
        let mut state = self.lock();
        if let Some(until) = state.pause {
            if Instant::now() < until {
                return None;
            }
            state.pause = None;
        }
        let slot = state.slot(self.udp_local, local);
        if slot.local != local {
            slot.local = local;
            slot.server.clear();
        }
        if slot.server.is_empty() {
            slot.client = rand::random();
        }
        let mut data = ArrayVec::new();
        data.try_extend_from_slice(&slot.client).ok();
        data.try_extend_from_slice(&slot.server).ok();
        Some(Sent { local, data })
    }

    pub(crate) fn check(&self, sent: Option<&Sent>, reply: &[u8]) -> Verdict {
        let Some(sent) = sent else {
            return Verdict::Take;
        };
        match reply_cookie(reply) {
            ReplyCookie::Found(rcode, Ok(cookie)) if cookie.client == sent.data[..8] => {
                if !cookie.server.is_empty() {
                    let mut state = self.lock();
                    let slot = state.slot(self.udp_local, sent.local);
                    if slot.local == sent.local {
                        slot.client = cookie.client;
                        slot.server.clear();
                        slot.server.try_extend_from_slice(&cookie.server).ok();
                    }
                }
                if rcode == RCode::BADCOOKIE {
                    Verdict::BadCookie
                } else {
                    Verdict::Take
                }
            }
            ReplyCookie::Found(..) => Verdict::Drop,
            _ if sent.data.len() > 8 => Verdict::Missing,
            ReplyCookie::Unreadable => Verdict::Take,
            ReplyCookie::Absent => {
                self.lock().pause = Instant::now().checked_add(UNSUPPORTED_PAUSE);
                Verdict::Take
            }
        }
    }

    pub(crate) fn forget(&self, sent: &Sent) {
        let mut state = self.lock();
        let slot = state.slot(self.udp_local, sent.local);
        if slot.local == sent.local && slot.client == sent.data[..8] {
            slot.server.clear();
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) fn check_cookie(
    cookies: Option<&Cookies>,
    sent: Option<&Sent>,
    reply: &[u8],
) -> Verdict {
    cookies.map_or(Verdict::Take, |c| c.check(sent, reply))
}

pub(crate) fn forget_cookie(cookies: Option<&Cookies>, sent: Option<&Sent>) {
    if let (Some(cookies), Some(sent)) = (cookies, sent) {
        cookies.forget(sent);
    }
}

fn reply_cookie(reply: &[u8]) -> ReplyCookie {
    reply_cookie_impl(reply).unwrap_or(ReplyCookie::Unreadable)
}

fn reply_cookie_impl(reply: &[u8]) -> Result<ReplyCookie> {
    let mut mr = MessageReader::new(reply)?;
    let header = mr.header()?;
    mr.skip_questions()?;
    while mr.has_records() {
        let marker = mr.record_marker()?;
        if marker.section() == RecordsSection::Additional && marker.rtype() == Type::OPT {
            let mut options = mr.edns_options_at(&marker)?;
            let option = loop {
                let code = options.next_code();
                match options.next() {
                    Some(Ok(o)) if o.code == EdnsOptionCode::COOKIE => break Ok(o),
                    Some(Ok(_)) => {}
                    Some(Err(e)) if code == Some(EdnsOptionCode::COOKIE) => break Err(e),
                    Some(Err(e)) => return Err(e),
                    None => return Ok(ReplyCookie::Absent),
                }
            };
            let opt = mr.opt_record(&marker)?;
            let rcode = RCode::extended(header.flags.response_code(), opt.rcode_extension());
            return Ok(ReplyCookie::Found(rcode, option.and_then(|o| o.data_as())));
        }
        mr.skip_record_data(&marker)?;
    }
    Ok(ReplyCookie::Absent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const UDP_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const TCP_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const OTHER_LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));

    // Builds a reply for example.com with an OPT record that carries the
    // given extended RCODE and option data.
    fn reply(rcode: RCode, options: &[u8]) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 1];
        msg[3] |= (rcode.value() & 0xF) as u8;
        msg.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        msg.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, (rcode.value() >> 4) as u8, 0, 0, 0]);
        msg.extend_from_slice(&(options.len() as u16).to_be_bytes());
        msg.extend_from_slice(options);
        msg
    }

    // Builds a reply for example.com without an OPT record.
    fn reply_without_opt() -> Vec<u8> {
        let mut msg = reply(RCode::NOERROR, b"");
        msg.truncate(msg.len() - 11);
        msg[11] = 0;
        msg
    }

    // Builds a COOKIE option with the client cookie and a server cookie.
    fn cookie(client: &[u8], server: &[u8]) -> Vec<u8> {
        let mut o = vec![0, 10];
        o.extend_from_slice(&((client.len() + server.len()) as u16).to_be_bytes());
        o.extend_from_slice(client);
        o.extend_from_slice(server);
        o
    }

    // Sends a query from UDP_LOCAL and caches the server cookie of a reply
    // to it.
    fn cached(cookies: &Cookies, server: &[u8]) -> Sent {
        let sent = cookies.udp_cookie().unwrap();
        let r = reply(RCode::NOERROR, &cookie(&sent.data()[..8], server));
        assert_eq!(cookies.check(Some(&sent), &r), Verdict::Take);
        cookies.udp_cookie().unwrap()
    }

    // Sends a new client cookie in every query until a server cookie is
    // cached, and the cached pair after. Simulates two queries to a server
    // not heard from yet, and two after its first reply.
    #[test]
    fn test_cookie() {
        let cookies = Cookies::new(UDP_LOCAL);

        // before a server cookie each query sends a new client cookie alone
        let a = cookies.udp_cookie().unwrap();
        let b = cookies.udp_cookie().unwrap();
        assert_eq!(a.data().len(), 8);
        assert_eq!(b.data().len(), 8);
        assert_ne!(a.data(), b.data());

        // a reply to the first query caches its client cookie with the
        // server cookie
        let server = [0xaa; 16];
        let r = reply(RCode::NOERROR, &cookie(a.data(), &server));
        assert_eq!(cookies.check(Some(&a), &r), Verdict::Take);

        // the queries after send the cached pair
        let expected = [a.data(), &server].concat();
        assert_eq!(cookies.udp_cookie().unwrap().data(), expected);
        assert_eq!(cookies.udp_cookie().unwrap().data(), expected);
    }

    // Takes a reply that echoes the client cookie and caches its server
    // cookie. Simulates a reply with a new server cookie, a BADCOOKIE reply,
    // and a reply that echoes the client cookie alone.
    #[test]
    fn test_check_good() {
        let cookies = Cookies::new(UDP_LOCAL);
        let sent = cached(&cookies, &[0xbb; 8]);
        let client = sent.data()[..8].to_vec();
        assert_eq!(sent.data(), [&client[..], &[0xbb; 8]].concat());

        // BADCOOKIE is told apart, and its server cookie replaces the cached one
        let server = [0xcc; 32];
        let r = reply(RCode::BADCOOKIE, &cookie(&client, &server));
        assert_eq!(cookies.check(Some(&sent), &r), Verdict::BadCookie);
        let sent = cookies.udp_cookie().unwrap();
        assert_eq!(sent.data(), [&client[..], &server].concat());

        // a reply with the client cookie alone keeps the cached server cookie
        let r = reply(RCode::NOERROR, &cookie(&client, b""));
        assert_eq!(cookies.check(Some(&sent), &r), Verdict::Take);
        assert_eq!(cookies.udp_cookie().unwrap().data(), sent.data());
    }

    // Builds the replies that cannot be read as far as their COOKIE option:
    // one whose NSID option runs past the OPT record over a COOKIE option
    // with the client cookie, and one cut in the middle of a record.
    fn unreadable(client: &[u8]) -> [Vec<u8>; 2] {
        let mut past = vec![0, 3, 0, 30];
        past.extend_from_slice(&cookie(client, &[0xaa; 8]));
        let mut cut = reply(RCode::NOERROR, &cookie(client, &[0xaa; 8]));
        cut[7] = 1;
        cut.truncate(12 + 17 + 4);
        [reply(RCode::NOERROR, &past), cut]
    }

    // Drops a reply whose COOKIE option holds another client cookie, has an
    // illegal length or runs past the OPT record, and keeps the cache.
    // Simulates a forged reply and malformed options.
    #[test]
    fn test_check_bad() {
        let cookies = Cookies::new(UDP_LOCAL);
        let sent = cached(&cookies, &[0xaa; 8]);
        let client = &sent.data()[..8];
        let mut other = client.to_vec();
        other[0] ^= 0xff;
        let mut past = cookie(client, &[0xaa; 8]);
        past[3] += 1;
        let bad = [
            reply(RCode::NOERROR, &cookie(&other, &[0xaa; 8])),
            reply(RCode::NOERROR, &cookie(&client[..7], b"")),
            reply(RCode::NOERROR, &cookie(client, &[0xaa; 7])),
            reply(RCode::NOERROR, &cookie(client, &[0xaa; 33])),
            reply(RCode::NOERROR, &past),
            reply(RCode::NOERROR, &past[..2]),
        ];
        for r in bad {
            // the reply is dropped and the cached pair is sent again
            assert_eq!(cookies.check(Some(&sent), &r), Verdict::Drop);
            assert_eq!(cookies.udp_cookie().unwrap().data(), sent.data());
        }
    }

    // Takes a reply that cannot be read to a query without a server cookie,
    // and keeps sending cookies, as a reply without a COOKIE option to such
    // a query is taken too. Simulates an option that runs past the OPT
    // record and a reply cut in the middle of a record, from a server not
    // heard from yet.
    #[test]
    fn test_check_unreadable() {
        let cookies = Cookies::new(UDP_LOCAL);
        let sent = cookies.udp_cookie().unwrap();
        for r in unreadable(sent.data()) {
            // the reply is taken, and the next query sends a cookie
            assert_eq!(cookies.check(Some(&sent), &r), Verdict::Take);
            assert!(cookies.udp_cookie().is_some());
        }
    }

    // Tells a reply that cannot be read to a query that sent a server cookie
    // apart as one without a COOKIE option, and keeps the cache. Simulates
    // an option that runs past the OPT record and a reply cut in the middle
    // of a record, from a server whose cookie is cached.
    #[test]
    fn test_check_unreadable_cached() {
        let cookies = Cookies::new(UDP_LOCAL);
        let sent = cached(&cookies, &[0xaa; 8]);
        for r in unreadable(&sent.data()[..8]) {
            // the reply is told apart, and the cached pair is sent again
            assert_eq!(cookies.check(Some(&sent), &r), Verdict::Missing);
            assert_eq!(cookies.udp_cookie().unwrap().data(), sent.data());
        }
    }

    // Tells a reply without a COOKIE option to a query that sent a server
    // cookie apart, and keeps the cache until the client forgets the server
    // cookie, after which the next query sends a new client cookie alone.
    // Simulates a forwarder that answers from its cache without a cookie,
    // and a server that stopped sending cookies.
    #[test]
    fn test_check_missing() {
        let other_option = reply(RCode::NOERROR, b"\x00\x03\x00\x00");
        for r in [reply_without_opt(), other_option] {
            let cookies = Cookies::new(UDP_LOCAL);
            let sent = cached(&cookies, &[0xaa; 8]);
            assert_eq!(sent.data().len(), 16);

            // the reply is told apart, and the cache is kept
            assert_eq!(cookies.check(Some(&sent), &r), Verdict::Missing);
            assert_eq!(cookies.udp_cookie().unwrap().data(), sent.data());

            // once forgotten, the next query sends a new client cookie alone
            cookies.forget(&sent);
            let next = cookies.udp_cookie().unwrap();
            assert_eq!(next.data().len(), 8);
            assert_ne!(next.data(), &sent.data()[..8]);
        }
    }

    // Forgets nothing for a query whose client cookie the cache no longer
    // holds. Simulates a late reply to a query sent before the client
    // cookie changed.
    #[test]
    fn test_forget_stale() {
        let cookies = Cookies::new(UDP_LOCAL);
        let first = cookies.udp_cookie().unwrap();
        let sent = cached(&cookies, &[0xaa; 8]);

        // forgetting for the earlier query keeps the cached pair
        cookies.forget(&first);
        assert_eq!(cookies.udp_cookie().unwrap().data(), sent.data());
    }

    // Takes a reply without a COOKIE option to a query without a server
    // cookie, and sends no client cookie for a while after, as the server
    // does not support cookies. Simulates a server without cookies, and the
    // end of the pause.
    #[test]
    fn test_check_unsupported() {
        for r in [
            reply_without_opt(),
            reply(RCode::NOERROR, b"\x00\x03\x00\x00"),
        ] {
            let cookies = Cookies::new(UDP_LOCAL);
            let sent = cookies.udp_cookie().unwrap();

            // the reply is taken and the queries after carry no cookie
            assert_eq!(cookies.check(Some(&sent), &r), Verdict::Take);
            assert!(cookies.udp_cookie().is_none());
            assert!(cookies.tcp_cookie(TCP_LOCAL).is_none());

            // a reply to a query without a cookie is taken as it is
            assert_eq!(cookies.check(None, &r), Verdict::Take);

            // at the end of the pause a new client cookie is sent
            cookies.lock().pause = Some(Instant::now());
            let next = cookies.udp_cookie().unwrap();
            assert_eq!(next.data().len(), 8);
            assert_ne!(next.data(), sent.data());
        }
    }

    // Keeps the cookies of a TCP connection from another local address
    // apart from those of the UDP socket, and drops them when the address
    // of the connections changes. Simulates a client whose TCP connections
    // leave from another address than its UDP socket.
    #[test]
    fn test_local_address() {
        let cookies = Cookies::new(UDP_LOCAL);
        let udp = cached(&cookies, &[0xaa; 8]);

        // a TCP query from the UDP address sends the cached pair
        assert_eq!(cookies.tcp_cookie(UDP_LOCAL).unwrap().data(), udp.data());

        // one from another address sends a new client cookie alone, and
        // caches its own server cookie
        let tcp = cookies.tcp_cookie(TCP_LOCAL).unwrap();
        assert_eq!(tcp.data().len(), 8);
        assert_ne!(tcp.data(), &udp.data()[..8]);
        let r = reply(RCode::NOERROR, &cookie(tcp.data(), &[0xbb; 8]));
        assert_eq!(cookies.check(Some(&tcp), &r), Verdict::Take);
        let tcp = cookies.tcp_cookie(TCP_LOCAL).unwrap();
        assert_eq!(tcp.data().len(), 16);

        // the UDP pair is kept
        assert_eq!(cookies.udp_cookie().unwrap().data(), udp.data());

        // a TCP query from a third address starts anew
        let other = cookies.tcp_cookie(OTHER_LOCAL).unwrap();
        assert_eq!(other.data().len(), 8);

        // and a late reply to the query from the second address is taken
        // but not cached
        let r = reply(RCode::NOERROR, &cookie(&tcp.data()[..8], &[0xcc; 8]));
        assert_eq!(cookies.check(Some(&tcp), &r), Verdict::Take);
        assert_eq!(cookies.tcp_cookie(OTHER_LOCAL).unwrap().data().len(), 8);
    }

    // Reads the first COOKIE option of a reply alone, as RFC 7873 section
    // 5.3 asks. Simulates a good cookie followed by a forged one, and the
    // other way around.
    #[test]
    fn test_check_first() {
        let cookies = Cookies::new(UDP_LOCAL);
        let sent = cookies.udp_cookie().unwrap();
        let mut other = sent.data().to_vec();
        other[0] ^= 0xff;
        let good = cookie(sent.data(), &[0xaa; 8]);
        let forged = cookie(&other, &[0xbb; 8]);

        // the first, forged, cookie drops the reply
        let r = reply(RCode::NOERROR, &[forged.clone(), good.clone()].concat());
        assert_eq!(cookies.check(Some(&sent), &r), Verdict::Drop);

        // the first, good, cookie is taken
        let r = reply(RCode::NOERROR, &[good, forged].concat());
        assert_eq!(cookies.check(Some(&sent), &r), Verdict::Take);
    }

    // Takes every reply and forgets nothing when the client has no
    // cookies. Simulates a reply with a COOKIE option and one without an
    // OPT record.
    #[test]
    fn test_check_cookie_off() {
        // both replies are taken
        let r = reply(RCode::NOERROR, &cookie(&[1; 8], &[0xaa; 8]));
        assert_eq!(check_cookie(None, None, &r), Verdict::Take);
        assert_eq!(
            check_cookie(None, None, &reply_without_opt()),
            Verdict::Take
        );

        // forgetting without cookies does nothing
        forget_cookie(None, None);
    }
}
