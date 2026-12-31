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
            clients::{
                config::{ProtocolStrategy, ClientConfig},
                cookies::{Cookies, Sent, Verdict, check_cookie, forget_cookie},
                query::{MsgBuf, write_query},
                reply::answer_flags,
            },
            constants::DNS_MESSAGE_BUFFER_MIN_LENGTH,
            message::Flags,
            names::Name,
            records::{data::RData, Class, RecordSet, Type},
            Result, errors::kind,
        };

        #runtime_imports

        pub struct ClientImpl {
            config: ClientConfig,
            sock: UdpSocket,
            buf: Vec<u8>,
            cookies: Option<Cookies>,
        }

        impl ClientImpl {
            pub async fn new(config: ClientConfig) -> Result<Self> {
                let sock = udp_socket(&config).await?;
                let buf = match config.buffer_size() {
                    0 => Vec::new(),
                    bs => vec![0; bs],
                };
                let cookies = if config.dns_cookies_ {
                    Some(Cookies::new(sock.local_addr()?.ip()))
                } else {
                    None
                };
                Ok(Self { config, sock, buf, cookies })
            }

            pub fn config(&self) -> &ClientConfig {
                &self.config
            }

            pub async fn query_raw(&self, qname: &str, qtype: Type, qclass: Class, buf: &mut [u8]) -> Result<usize> {
                if buf.len() < DNS_MESSAGE_BUFFER_MIN_LENGTH {
                    return kind::BUFFER_TOO_SHORT.into();
                }
                let name = Name::try_from(qname)?;
                let cookies = self.cookies.as_ref();
                let cookie = match self.config.protocol_strategy_ {
                    ProtocolStrategy::Tcp => None,
                    _ => cookies.and_then(Cookies::udp_cookie),
                };
                let (msg_id, msg) = write_query(
                    &self.config,
                    cookie.as_ref().map(Sent::data),
                    qname,
                    qtype,
                    qclass,
                    buf.len(),
                )?;
                let mut ctx = ClientCtx {
                    qname,
                    name,
                    qtype,
                    qclass,
                    sock: &self.sock,
                    config: &self.config,
                    cookies,
                    cookie,
                    stale: false,
                    msg_id,
                    msg,
                    buf
                };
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
            cookies: Option<&'c Cookies>,
            cookie: Option<Sent>,
            stale: bool,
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
                if !self.udp_first() {
                    return self.tcp_query().await;
                }

                let (mut size, mut flags, mut verdict) = self.udp_exchange_loop().await?;
                if verdict == Verdict::BadCookie {
                    self.rewrite(self.cookies.and_then(Cookies::udp_cookie))?;
                    (size, flags, verdict) = self.udp_exchange_loop().await?;
                }

                if (flags.truncated() || verdict != Verdict::Take) && self.tcp_allowed() {
                    self.tcp_query().await
                } else {
                    Ok(size)
                }
            }

            async fn tcp_query(&mut self) -> Result<usize> {
                let (size, badcookie) = self.tcp_exchange().await?;
                if badcookie {
                    Ok(self.tcp_exchange().await?.0)
                } else {
                    Ok(size)
                }
            }

            fn rewrite(&mut self, cookie: Option<Sent>) -> Result<()> {
                self.cookie = cookie;
                self.stale = false;
                (self.msg_id, self.msg) = write_query(
                    self.config,
                    self.cookie.as_ref().map(Sent::data),
                    self.qname,
                    self.qtype,
                    self.qclass,
                    self.buf.len(),
                )?;
                Ok(())
            }

            async fn tcp_exchange(&mut self) -> Result<(usize, bool)> {
                let mut sock = tcp_socket(self.config).await?;

                if let Some(cookies) = self.cookies {
                    self.rewrite(cookies.tcp_cookie(sock.local_addr()?.ip()))?;
                }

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
                let badcookie =
                    match check_cookie(self.cookies, self.cookie.as_ref(), &self.buf[..response_size]) {
                        Verdict::Take => false,
                        Verdict::BadCookie => true,
                        Verdict::Missing => {
                            forget_cookie(self.cookies, self.cookie.as_ref());
                            false
                        }
                        Verdict::Drop => return kind::UNEXPECTED_RESPONSE.into(),
                    };

                Ok((response_size, badcookie))
            }

            async fn udp_exchange_loop(&mut self) -> Result<(usize, Flags, Verdict)> {
                loop {
                    if self.stale {
                        self.rewrite(self.cookies.and_then(Cookies::udp_cookie))?;
                    }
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

            async fn udp_receive_loop(&mut self) -> Result<(usize, Flags, Verdict)> {
                loop {
                    let size = self.sock.recv(self.buf).await?;

                    let Some(flags) = answer_flags(
                        &self.buf[..size],
                        self.msg_id,
                        &self.name,
                        self.qtype,
                        self.qclass,
                        true,
                    ) else {
                        continue;
                    };
                    if flags.truncated() && self.tcp_allowed() {
                        return Ok((size, flags, Verdict::Take));
                    }
                    match check_cookie(self.cookies, self.cookie.as_ref(), &self.buf[..size]) {
                        Verdict::Drop => {}
                        Verdict::Missing if !self.tcp_allowed() => {
                            forget_cookie(self.cookies, self.cookie.as_ref());
                            self.stale = true;
                        }
                        verdict => return Ok((size, flags, verdict)),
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
