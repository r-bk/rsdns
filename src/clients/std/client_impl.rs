use crate::{
    clients::{
        config::{ClientConfig, ProtocolStrategy},
        query::{MsgBuf, write_query},
        reply::answer_flags,
    },
    constants::DNS_MESSAGE_BUFFER_MIN_LENGTH,
    errors::{Result, kind},
    message::Flags,
    names::Name,
    records::{Class, RecordSet, Type, data::RData},
};
use std::{
    io::{Read, Write},
    net::{TcpStream, UdpSocket},
    time::{Duration, Instant},
};

struct ClientCtx<'b, 'c, 'd> {
    name: Name,
    qtype: Type,
    qclass: Class,
    sock: &'b UdpSocket,
    config: &'c ClientConfig,
    msg_id: u16,
    msg: MsgBuf,
    buf: &'d mut [u8],
    start: Instant,
    query_start: Instant,
}

pub(crate) struct ClientImpl {
    config: ClientConfig,
    socket: UdpSocket,
    buf: Vec<u8>,
}

impl ClientImpl {
    pub fn new(config: ClientConfig) -> Result<Self> {
        let socket = UdpSocket::bind(config.bind_addr_)?;
        socket.connect(config.nameserver_)?;

        let buf = match config.buffer_size() {
            0 => Vec::new(),
            bs => vec![0; bs],
        };

        Ok(Self {
            config,
            socket,
            buf,
        })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.config
    }

    pub fn query_raw(
        &self,
        qname: &str,
        qtype: Type,
        qclass: Class,
        buf: &mut [u8],
    ) -> Result<usize> {
        if buf.len() < DNS_MESSAGE_BUFFER_MIN_LENGTH {
            return kind::BUFFER_TOO_SHORT.into();
        }
        let now = Instant::now();
        let name = Name::try_from(qname)?;
        let (msg_id, msg) = write_query(&self.config, qname, qtype, qclass, buf.len())?;
        let mut ctx = ClientCtx {
            name,
            qtype,
            qclass,
            sock: &self.socket,
            config: &self.config,
            msg_id,
            msg,
            buf,
            start: now,
            query_start: now,
        };
        ctx.query_raw()
    }

    pub fn query_rrset<D: RData>(&mut self, qname: &str, qclass: Class) -> Result<RecordSet<D>> {
        if self.config.buffer_size() == 0 {
            return kind::ZERO_BUFFER_SIZE.into();
        }
        if !qclass.is_data_class() || !D::RTYPE.is_read_in(qclass) {
            return kind::UNSUPPORTED_CLASS.into();
        }
        let mut buf = std::mem::take(&mut self.buf);
        buf.resize(self.config.buffer_size(), 0);
        let result = self
            .query_raw(qname, D::RTYPE, qclass, &mut buf)
            .and_then(|len| RecordSet::from_msg(&buf[..len]));
        self.buf = buf;
        result
    }
}

impl ClientCtx<'_, '_, '_> {
    #[inline]
    fn query_raw(&mut self) -> Result<usize> {
        match self.query_raw_impl() {
            Err(e) if e.kind() == kind::TIMED_OUT => kind::QUERY_TIMEOUT.into(),
            Err(e) if e.kind() == kind::WOULD_BLOCK => kind::QUERY_TIMEOUT.into(),
            Ok(s) => Ok(s),
            Err(e) => Err(e),
        }
    }

    fn query_raw_impl(&mut self) -> Result<usize> {
        if self.udp_first() {
            let (size, flags) = self.udp_exchange()?;

            if flags.truncated() && self.tcp_allowed() {
                self.tcp_exchange()
            } else {
                Ok(size)
            }
        } else {
            self.tcp_exchange()
        }
    }

    fn tcp_exchange(&mut self) -> Result<usize> {
        let mut sock = TcpStream::connect_timeout(&self.config.nameserver_, self.lifetime_left()?)?;

        Self::set_timeout_tcp(&sock, self.lifetime_left()?)?;
        sock.write_all(&self.msg)?;

        Self::set_timeout_tcp(&sock, self.lifetime_left()?)?;
        let mut response_size_buf = [0u8; 2];
        sock.read_exact(&mut response_size_buf)?;

        let response_size = u16::from_be_bytes(response_size_buf) as usize;
        if response_size > self.buf.len() {
            return kind::BUFFER_TOO_SHORT.into();
        }

        Self::set_timeout_tcp(&sock, self.lifetime_left()?)?;
        sock.read_exact(&mut self.buf[..response_size])?;

        answer_flags(
            &self.buf[..response_size],
            self.msg_id,
            &self.name,
            self.qtype,
            self.qclass,
            false,
        )
        .ok_or(kind::UNEXPECTED_RESPONSE)?;

        Ok(response_size)
    }

    fn udp_exchange(&mut self) -> Result<(usize, Flags)> {
        loop {
            self.query_start = Instant::now();
            Self::set_timeout_udp(self.sock, self.lifetime_left()?)?;

            self.sock.send(&self.msg[2..])?;

            match self.udp_receive_loop() {
                Ok(v) => break Ok(v),
                Err(e) if e.kind() == kind::WOULD_BLOCK => continue,
                Err(e) if e.kind() == kind::TIMED_OUT => continue,
                Err(v) => break Err(v),
            }
        }
    }

    fn udp_receive_loop(&mut self) -> Result<(usize, Flags)> {
        loop {
            Self::set_timeout_udp(self.sock, self.query_left()?)?;

            let size = self.sock.recv(self.buf)?;

            if let Some(flags) = answer_flags(
                &self.buf[..size],
                self.msg_id,
                &self.name,
                self.qtype,
                self.qclass,
                true,
            ) {
                return Ok((size, flags));
            }
        }
    }

    #[inline]
    fn udp_first(&self) -> bool {
        match self.config.protocol_strategy_ {
            ProtocolStrategy::Udp | ProtocolStrategy::NoTcp => true,
            ProtocolStrategy::Tcp => false,
        }
    }

    #[inline]
    fn tcp_allowed(&self) -> bool {
        self.config.protocol_strategy_ != ProtocolStrategy::NoTcp
    }

    fn set_timeout_udp(sock: &UdpSocket, timeout: Duration) -> Result<()> {
        let timeout = Some(timeout);
        sock.set_read_timeout(timeout)?;
        sock.set_write_timeout(timeout)?;
        Ok(())
    }

    fn set_timeout_tcp(sock: &TcpStream, timeout: Duration) -> Result<()> {
        let timeout = Some(timeout);
        sock.set_read_timeout(timeout)?;
        sock.set_write_timeout(timeout)?;
        Ok(())
    }

    fn lifetime_left(&self) -> Result<Duration> {
        let elapsed = self.start.elapsed();
        if elapsed >= self.config.query_lifetime_ {
            return kind::QUERY_TIMEOUT.into();
        }
        Ok(self.config.query_lifetime_ - elapsed)
    }

    fn query_left(&self) -> Result<Duration> {
        let lifetime_left = self.lifetime_left()?;

        let timeout = match self.config.query_timeout_ {
            Some(duration) => duration,
            _ => self.config.query_lifetime_,
        };

        let elapsed = self.query_start.elapsed();
        if elapsed >= timeout {
            return kind::TIMED_OUT.into();
        }

        Ok((timeout - elapsed).min(lifetime_left))
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        clients::{ClientConfig, std::Client},
        errors::kind,
        records::{
            Class,
            data::{A, Aaaa},
        },
    };

    // Exercises query_rrset on types that their RFCs define in class IN alone.
    // Simulates queries of AAAA and A in class CH, which fail before a query
    // is sent: the nameserver is a closed port of the loopback, so a sent
    // query would fail with another error.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_query_rrset_class_specific_type() {
        // a client of a nameserver that does not answer
        let config = ClientConfig::with_nameserver("127.0.0.1:9".parse().unwrap());
        let mut client = Client::new(config).unwrap();

        // AAAA and A of class CH fail with UNSUPPORTED_CLASS
        let res = client.query_rrset::<Aaaa>("example.com", Class::CH);
        assert!(matches!(res, Err(e) if e.kind() == kind::UNSUPPORTED_CLASS));
        let res = client.query_rrset::<A>("example.com", Class::CH);
        assert!(matches!(res, Err(e) if e.kind() == kind::UNSUPPORTED_CLASS));
    }
}
