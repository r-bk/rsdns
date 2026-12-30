use proc_macro2::TokenStream;
use quote::quote;

pub fn render(crate_name: &str) -> TokenStream {
    let tokio = crate_name == "tokio";

    let runtime_imports = if tokio {
        quote! {
            use tokio::{
                net::{TcpStream, UdpSocket},
                io::{AsyncReadExt, AsyncWriteExt},
                time::timeout
            };

            #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
            use tokio::net::TcpSocket;
        }
    } else {
        quote! {
            use smol::{
                net::{TcpStream, UdpSocket},
                io::{AsyncReadExt, AsyncWriteExt},
            };
            use smol_timeout::TimeoutExt;
        }
    };

    let timed_query = if tokio {
        quote! {
            match timeout(query_lifetime, future).await {
                Ok(res) => res,
                Err(_) => kind::QUERY_TIMEOUT.into(),
            }
        }
    } else {
        quote! {
            match future.timeout(query_lifetime).await {
                Some(res) => res,
                None => kind::QUERY_TIMEOUT.into(),
            }
        }
    };

    let timed_receive = if tokio {
        quote! {
            match timeout(query_timeout, future).await {
                Ok(res) => return res,
                Err(_) => continue,
            };
        }
    } else {
        quote! {
            match future.timeout(query_timeout).await {
                Some(res) => return res,
                None => continue,
            };
        }
    };

    let socket2_fns = tokio.then(|| {
        quote! {
            #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
            fn bind_device_error(e: std::io::Error) -> crate::errors::Error {
                let k = crate::errors::ErrorKind::from(e.kind());
                if k == kind::OTHER {
                    kind::BIND_DEVICE_FAILED.into()
                } else {
                    k.into()
                }
            }

            #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
            async fn udp_socket(config: &ClientConfig) -> Result<UdpSocket> {
                if config.interface_.is_empty() {
                    return udp_socket_simple(config).await;
                }

                let mut interface = config.interface_;
                interface.try_push(char::default()).ok();

                let sock = socket2::Socket::new(
                    socket2::Domain::for_address(config.nameserver_),
                    socket2::Type::DGRAM.nonblocking().cloexec(),
                    Some(socket2::Protocol::UDP)
                )?;

                sock.bind_device(Some(interface.as_bytes())).map_err(bind_device_error)?;

                let sockaddr = socket2::SockAddr::from(config.bind_addr_);
                sock.bind(&sockaddr)?;

                let sockaddr = socket2::SockAddr::from(config.nameserver_);
                sock.connect(&sockaddr)?;

                let std_sock = std::net::UdpSocket::from(sock);

                Ok(UdpSocket::from_std(std_sock)?)
            }

            #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
            async fn tcp_socket(config: &ClientConfig) -> Result<TcpStream> {
                if config.interface_.is_empty() {
                    return tcp_socket_simple(config).await;
                }

                let mut interface = config.interface_;
                interface.try_push(char::default()).ok();

                let sock = socket2::Socket::new(
                    socket2::Domain::for_address(config.nameserver_),
                    socket2::Type::STREAM.nonblocking().cloexec(),
                    Some(socket2::Protocol::TCP)
                )?;

                sock.bind_device(Some(interface.as_bytes())).map_err(bind_device_error)?;
                sock.set_tcp_nodelay(true)?;

                let tcp_socket = TcpSocket::from_std_stream(sock.into());

                Ok(tcp_socket.connect(config.nameserver_).await?)
            }
        }
    });

    let simple_socket_cfg = tokio.then(|| {
        quote! {
            #[cfg(not(all(target_os = "linux", feature = "net-tokio", feature = "socket2")))]
        }
    });

    quote! {
        use crate::{
            clients::{config::{ProtocolStrategy, ClientConfig, EDns}, reply::answer_flags},
            constants::DNS_MESSAGE_BUFFER_MIN_LENGTH,
            message::{Flags, QueryWriter},
            names::Name,
            records::{data::RData, Class, RecordSet, Opt, Type},
            Result, errors::kind,
        };

        #runtime_imports

        const QUERY_BUFFER_SIZE: usize = 288;
        type MsgBuf = arrayvec::ArrayVec<u8, QUERY_BUFFER_SIZE>;

        pub struct ClientImpl {
            config: ClientConfig,
            sock: UdpSocket,
            buf: Vec<u8>,
        }

        impl ClientImpl {
            pub async fn new(config: ClientConfig) -> Result<Self> {
                let sock = udp_socket(&config).await?;
                let buf = match config.buffer_size() {
                    0 => Vec::new(),
                    bs => vec![0; bs],
                };
                Ok(Self { config, sock, buf })
            }

            pub fn config(&self) -> &ClientConfig {
                &self.config
            }

            pub async fn query_raw(&self, qname: &str, qtype: Type, qclass: Class, buf: &mut [u8]) -> Result<usize> {
                if buf.len() < DNS_MESSAGE_BUFFER_MIN_LENGTH {
                    return kind::BUFFER_TOO_SHORT.into();
                }
                let mut ctx = ClientCtx {
                    qname,
                    name: Name::try_from(qname)?,
                    qtype,
                    qclass,
                    sock: &self.sock,
                    config: &self.config,
                    msg_id: 0,
                    msg: MsgBuf::from([0; QUERY_BUFFER_SIZE]),
                    buf
                };
                ctx.prepare_message()?;
                ctx.query_raw().await
            }

            #[allow(clippy::await_holding_refcell_ref)]
            pub async fn query_rrset<D: RData>(&mut self, qname: &str, qclass: Class) -> Result<RecordSet<D>> {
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
                    .await
                    .and_then(|len| RecordSet::from_msg(&buf[..len]));
                self.buf = buf;
                result
            }
        }

        struct ClientCtx<'a, 'b, 'c, 'd> {
            qname: &'a str,
            name: Name,
            qtype: Type,
            qclass: Class,
            sock: &'b UdpSocket,
            config: &'c ClientConfig,
            msg_id: u16,
            msg: MsgBuf,
            buf: &'d mut [u8],
        }

        impl ClientCtx<'_, '_, '_, '_> {
            async fn query_raw(&mut self) -> Result<usize> {
                let query_lifetime = self.config.query_lifetime();

                let future = self.query_raw_impl();

                #timed_query
            }

            async fn query_raw_impl(&mut self) -> Result<usize> {
                if self.udp_first() {
                    let (size, flags) = self.udp_exchange_loop().await?;

                    if flags.truncated() && self.tcp_allowed() {
                        self.tcp_exchange().await
                    } else {
                        Ok(size)
                    }
                } else {
                    self.tcp_exchange().await
                }
            }

            async fn tcp_exchange(&mut self) -> Result<usize> {
                let mut sock = tcp_socket(self.config).await?;

                sock.write_all(&self.msg).await?;

                let mut response_size_buf = [0u8; 2];
                sock.read_exact(&mut response_size_buf).await?;

                let response_size = u16::from_be_bytes(response_size_buf) as usize;

                if response_size > self.buf.len() {
                    return kind::BUFFER_TOO_SHORT.into();
                }

                sock.read_exact(&mut self.buf[..response_size]).await?;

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

            async fn udp_exchange_loop(&mut self) -> Result<(usize, Flags)> {
                loop {
                    self.sock.send(&self.msg[2..]).await?;

                    let query_timeout = self.config.query_timeout();

                    let future = self.udp_receive_loop();

                    if let Some(query_timeout) = query_timeout {
                        #timed_receive
                    } else {
                        return future.await;
                    }
                }
            }

            async fn udp_receive_loop(&mut self) -> Result<(usize, Flags)> {
                loop {
                    let size = self.sock.recv(self.buf).await?;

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

            fn prepare_message(&mut self) -> Result<()> {
                let opt = match self.config.edns_ {
                    EDns::On {
                        version,
                        udp_payload_size
                    } => {
                        let ups = (udp_payload_size as usize).min(self.buf.len());
                        Some(
                            Opt::new(version, ups as u16)
                                .with_dnssec_ok(self.config.dnssec_ok_)
                                .with_compact_answers_ok(self.config.compact_answers_ok_),
                        )
                    },
                    EDns::Off => None,
                };
                let mut qw = QueryWriter::new(&mut self.msg);
                self.msg_id = qw.message_id();
                let msg_len = qw.write(self.qname, self.qtype, self.qclass,
                                       self.config.query_flags(), opt)?;
                self.msg.truncate(msg_len);
                Ok(())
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
        }

        #socket2_fns

        #[inline(always)]
        async fn udp_socket_simple(config: &ClientConfig) -> Result<UdpSocket> {
            let sock = UdpSocket::bind(config.bind_addr_).await?;
            sock.connect(config.nameserver_).await?;
            Ok(sock)
        }

        #[inline(always)]
        async fn tcp_socket_simple(config: &ClientConfig) -> Result<TcpStream> {
            let sock = TcpStream::connect(config.nameserver_).await?;
            sock.set_nodelay(true)?;
            Ok(sock)
        }

        #simple_socket_cfg
        #[inline(always)]
        async fn udp_socket(config: &ClientConfig) -> Result<UdpSocket> {
            udp_socket_simple(config).await
        }

        #simple_socket_cfg
        #[inline(always)]
        async fn tcp_socket(config: &ClientConfig) -> Result<TcpStream> {
            tcp_socket_simple(config).await
        }
    }
}
