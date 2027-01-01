//! Defines configuration for clients.
use crate::{
    Result,
    clients::{EDns, ProtocolStrategy, Recursion},
    constants::{
        DNS_MESSAGE_BUFFER_MIN_LENGTH, DNS_MESSAGE_MAX_LENGTH, DOMAIN_NAME_MAX_LENGTH,
        HEADER_LENGTH,
    },
    errors::kind,
    message::Flags,
    records::{EdnsOption, EdnsOptionCode},
};
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    time::Duration,
};

#[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
const INTERFACE_NAME_MAX_LENGTH: usize = 16; // socket(7), IFNAMSIZ

const QUERY_TIMEOUT_MIN: Duration = Duration::from_millis(1);

#[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
type InterfaceName = arrayvec::ArrayString<INTERFACE_NAME_MAX_LENGTH>;

pub(crate) const COOKIE_OPTION_MAX_LENGTH: usize = 4 + 8 + 32;

const EDNS_OPTIONS_MAX_LENGTH: usize =
    DNS_MESSAGE_MAX_LENGTH - HEADER_LENGTH - DOMAIN_NAME_MAX_LENGTH - 4 - 11;

/// Configuration for clients.
#[derive(Clone, Eq, PartialEq, Debug)]
#[must_use]
pub struct ClientConfig {
    pub(crate) nameserver_: SocketAddr,
    pub(crate) bind_addr_: SocketAddr,
    #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
    pub(crate) interface_: InterfaceName,
    pub(crate) query_lifetime_: Duration,
    pub(crate) query_timeout_: Option<Duration>,
    pub(crate) protocol_strategy_: ProtocolStrategy,
    pub(crate) recursion_: Recursion,
    pub(crate) authentic_data_: bool,
    pub(crate) checking_disabled_: bool,
    pub(crate) dnssec_ok_: bool,
    pub(crate) compact_answers_ok_: bool,
    pub(crate) buffer_size_: usize,
    pub(crate) edns_: EDns,
    pub(crate) edns_options_: Vec<(EdnsOptionCode, Vec<u8>)>,
    pub(crate) dns_cookies_: bool,
}

impl ClientConfig {
    /// Creates the default client configuration.
    pub fn new() -> ClientConfig {
        ClientConfig::default()
    }

    /// Creates the default client configuration with a specific nameserver.
    pub fn with_nameserver(nameserver: SocketAddr) -> ClientConfig {
        let bind_addr = if nameserver.is_ipv4() {
            Self::ipv4_unspecified()
        } else {
            Self::ipv6_unspecified()
        };
        ClientConfig {
            nameserver_: nameserver,
            bind_addr_: bind_addr,
            ..Default::default()
        }
    }

    /// Checks if the nameserver is specified.
    ///
    /// The default configuration doesn't specify a nameserver.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// # use std::net::{SocketAddr, IpAddr, Ipv4Addr};
    /// let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    /// assert!(!ClientConfig::new().has_nameserver());
    /// assert!(ClientConfig::with_nameserver(addr).has_nameserver());
    /// ```
    pub fn has_nameserver(&self) -> bool {
        self.nameserver_ != Self::ipv4_unspecified() && self.nameserver_ != Self::ipv6_unspecified()
    }

    /// Returns the nameserver address.
    ///
    /// By default a nameserver is not specified. Use [`set_nameserver`] or [`with_nameserver`]
    /// to specify a nameserver of your choice.
    ///
    /// Default: `0.0.0.0:0`
    ///
    /// [`set_nameserver`]: ClientConfig::set_nameserver
    /// [`with_nameserver`]: ClientConfig::with_nameserver
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// # use std::{net::{IpAddr, SocketAddr}, str::FromStr};
    /// # fn foo() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut conf = ClientConfig::new();
    /// assert_eq!(conf.nameserver(), SocketAddr::from_str("0.0.0.0:0")?);
    ///
    /// conf = conf.set_nameserver(SocketAddr::from_str("127.0.0.53:53")?);
    /// assert_eq!(conf.nameserver().ip(), IpAddr::from_str("127.0.0.53")?);
    /// assert_eq!(conf.nameserver().port(), 53);
    /// # Ok(())
    /// # }
    ///
    /// ```
    pub fn nameserver(&self) -> SocketAddr {
        self.nameserver_
    }

    /// Sets the nameserver address.
    ///
    /// This method is useful to specify a nameserver of your choice, or to create identical
    /// configuration with several different nameservers.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// # use std::{net::SocketAddr, str::FromStr, time::Duration};
    /// # fn foo() -> Result<(), Box<dyn std::error::Error>> {
    /// #
    /// let conf1 = ClientConfig::with_nameserver(SocketAddr::from_str("127.0.0.53:53")?)
    ///     .set_query_lifetime(Duration::from_secs(5));
    ///
    /// let conf2 = conf1
    ///     .clone()
    ///     .set_nameserver(SocketAddr::from_str("8.8.8.8:53")?);
    ///
    /// assert_eq!(conf1.nameserver(), SocketAddr::from_str("127.0.0.53:53")?);
    /// assert_eq!(conf1.query_lifetime(), Duration::from_secs(5));
    /// assert_eq!(conf2.nameserver(), SocketAddr::from_str("8.8.8.8:53")?);
    /// assert_eq!(conf2.query_lifetime(), Duration::from_secs(5));
    /// #
    /// # Ok(())
    /// # }
    /// ```
    pub fn set_nameserver(mut self, nameserver: SocketAddr) -> Self {
        self.nameserver_ = nameserver;

        if self.nameserver_.is_ipv6() && self.bind_addr_ == Self::ipv4_unspecified() {
            self.bind_addr_ = Self::ipv6_unspecified();
        }

        if self.nameserver_.is_ipv4() && self.bind_addr_ == Self::ipv6_unspecified() {
            self.bind_addr_ = Self::ipv4_unspecified();
        }

        self
    }

    /// Returns the UDP socket local bind address.
    ///
    /// Default: `0.0.0.0:0`.
    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr_
    }

    /// Sets the UDP socket local bind address.
    ///
    /// See [`bind_addr`] for more information.
    ///
    /// [`bind_addr`]: Self::bind_addr
    pub fn set_bind_addr(mut self, bind_addr: SocketAddr) -> Self {
        self.bind_addr_ = bind_addr;
        self
    }

    /// Returns the interface name to bind to.
    ///
    /// This option forces a client to bind all sockets to a specified interface using the
    /// `SO_BINDTODEVICE` socket option (see `socket(7)` man page).
    ///
    /// `interface_name` should be a non-empty string shorter than 16 bytes (`IFNAMSIZ`).
    /// Whitespace characters and `'/'` are considered invalid for interface names.
    ///
    /// This option is handy when you have multiple network interfaces with the same IP address.
    /// In this case [`bind_addr`] cannot be used to identify the correct network interface.
    ///
    /// Default: `None`.
    ///
    /// [`bind_addr`]: Self::bind_addr
    #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2")))
    )]
    pub fn bind_device(&self) -> Option<&str> {
        if !self.interface_.is_empty() {
            Some(self.interface_.as_str())
        } else {
            None
        }
    }

    /// Sets the interface name to bind to.
    ///
    /// See [`bind_device`] for more information.
    ///
    /// [`bind_device`]: Self::bind_device
    #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2")))
    )]
    pub fn set_bind_device(mut self, interface_name: Option<&str>) -> Result<Self> {
        match interface_name {
            Some(bd) => {
                if bd.is_empty() || bd.len() >= self.interface_.capacity() {
                    return kind::BAD_INTERFACE_NAME_LENGTH.into();
                }
                for b in bd.as_bytes() {
                    if b.is_ascii_whitespace() || *b == b'/' {
                        return kind::BAD_INTERFACE_NAME_CHAR.into();
                    }
                }
                self.interface_.clear();
                self.interface_.try_push_str(bd).ok();
            }
            None => self.interface_.clear(),
        }
        Ok(self)
    }

    /// Returns the query lifetime duration.
    ///
    /// Query lifetime duration is the upper bound on the overall query duration, including all
    /// UDP retries. This value should be greater than [`query_timeout`], if the latter is set.
    ///
    /// Default: `10 sec`.
    ///
    /// [`query_timeout`]: Self::query_timeout
    pub fn query_lifetime(&self) -> Duration {
        self.query_lifetime_
    }

    /// Sets the query lifetime duration.
    ///
    /// See [`query_lifetime`] for more information.
    ///
    /// [`query_lifetime`]: Self::query_lifetime
    pub fn set_query_lifetime(mut self, query_lifetime: Duration) -> Self {
        self.query_lifetime_ = query_lifetime;
        self
    }

    /// Returns the UDP query timeout duration.
    ///
    /// Query timeout duration denotes the time to wait until an unanswered UDP query is resent.
    /// This value should be smaller than [`query_lifetime`].
    /// During its lifetime a query may be resent several times before timing out.
    ///
    /// This option may be `None`, in which case an unanswered UDP query is never retried.
    /// A duration shorter than 1 ms fails the creation of a client that sends
    /// queries over UDP with [`QUERY_TIMEOUT_TOO_SHORT`].
    ///
    /// Default: `2 sec`.
    ///
    /// [`query_lifetime`]: Self::query_lifetime
    /// [`QUERY_TIMEOUT_TOO_SHORT`]: crate::errors::kind::QUERY_TIMEOUT_TOO_SHORT
    pub fn query_timeout(&self) -> Option<Duration> {
        self.query_timeout_
    }

    /// Sets the UDP query timeout duration.
    ///
    /// See [`query_timeout`] for more information.
    ///
    /// [`query_timeout`]: Self::query_timeout
    pub fn set_query_timeout(mut self, query_timeout: Option<Duration>) -> Self {
        self.query_timeout_ = query_timeout;
        self
    }

    /// Returns the protocol strategy.
    ///
    /// See [`ProtocolStrategy`] for more information.
    ///
    /// Default: [`ProtocolStrategy::Udp`]
    pub fn protocol_strategy(&self) -> ProtocolStrategy {
        self.protocol_strategy_
    }

    /// Sets the protocol strategy.
    ///
    /// See [`protocol_strategy`] for more information.
    ///
    /// [`protocol_strategy`]: Self::protocol_strategy
    pub fn set_protocol_strategy(mut self, strategy: ProtocolStrategy) -> Self {
        self.protocol_strategy_ = strategy;
        self
    }

    /// Returns the recursion option.
    ///
    /// Specifies if to set the recursion flag in the query.
    ///
    /// Default: [`Recursion::On`]
    pub fn recursion(&self) -> Recursion {
        self.recursion_
    }

    /// Sets the recursion option.
    ///
    /// See [`recursion`] for more information.
    ///
    /// [`recursion`]: Self::recursion
    pub fn set_recursion(mut self, recursion: Recursion) -> Self {
        self.recursion_ = recursion;
        self
    }

    /// Returns whether to set the AD flag in the query.
    ///
    /// A validating resolver sets the AD flag in its response only to a query that sets the AD
    /// or the DO flag. Set this option, or [`set_dnssec_ok`], to receive the AD flag, which
    /// [`Flags::authentic_data`] returns for the response of `query_raw`. A `RecordSet` holds no
    /// header flags.
    ///
    /// Default: `false`
    ///
    /// [RFC 6840 section 5.8](https://www.rfc-editor.org/rfc/rfc6840.html#section-5.8)
    ///
    /// [`Flags::authentic_data`]: crate::message::Flags::authentic_data
    /// [`set_dnssec_ok`]: Self::set_dnssec_ok
    pub fn authentic_data(&self) -> bool {
        self.authentic_data_
    }

    /// Sets whether to set the AD flag in the query.
    ///
    /// See [`authentic_data`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// let conf = ClientConfig::new().set_authentic_data(true);
    /// assert!(conf.authentic_data());
    /// ```
    ///
    /// [`authentic_data`]: Self::authentic_data
    pub fn set_authentic_data(mut self, authentic_data: bool) -> Self {
        self.authentic_data_ = authentic_data;
        self
    }

    /// Returns whether to set the CD flag in the query.
    ///
    /// The CD flag asks a validating resolver to return the data without validating it.
    ///
    /// Default: `false`
    ///
    /// [RFC 4035 section 3.2.2](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.2)
    pub fn checking_disabled(&self) -> bool {
        self.checking_disabled_
    }

    /// Sets whether to set the CD flag in the query.
    ///
    /// See [`checking_disabled`] for more information.
    ///
    /// [`checking_disabled`]: Self::checking_disabled
    pub fn set_checking_disabled(mut self, checking_disabled: bool) -> Self {
        self.checking_disabled_ = checking_disabled;
        self
    }

    /// Returns whether to set the DO flag in the query.
    ///
    /// The DO flag of the `OPT` record asks the server to add the DNSSEC records that
    /// authenticate its answer, such as the RRSIG records of the answer and the NSEC or NSEC3
    /// records that prove that a name or a type does not exist. Without it a server returns
    /// DNSSEC records only of the type that the query asks for. Like [`set_authentic_data`], the
    /// DO flag lets a validating resolver set the AD flag in its response.
    ///
    /// A server that implements compact denial of existence answers a query with the DO flag for
    /// a name that does not exist with `NOERROR` rather than `NXDOMAIN`, and an NSEC record that
    /// lists the NXNAME type, so that `query_rrset` fails with `NO_ANSWER` rather than
    /// `NXDOMAIN`. Set [`set_compact_answers_ok`] to ask such a server for `NXDOMAIN`.
    ///
    /// The DO flag needs EDNS: creating a client with this option and [`EDns::Off`] fails with
    /// [`EDNS_FLAG_WITHOUT_EDNS`]. The DNSSEC records make a response larger, so that more
    /// responses arrive truncated over UDP. A `RecordSet` leaves out the records of the other
    /// types; read them from the response of `query_raw`.
    ///
    /// Default: `false`
    ///
    /// [RFC 3225](https://www.rfc-editor.org/rfc/rfc3225.html),
    /// [RFC 4035 section 3.2.1](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.2.1),
    /// [RFC 9824 section 6](https://www.rfc-editor.org/rfc/rfc9824.html#section-6)
    ///
    /// [`set_authentic_data`]: Self::set_authentic_data
    /// [`set_compact_answers_ok`]: Self::set_compact_answers_ok
    /// [`EDNS_FLAG_WITHOUT_EDNS`]: crate::errors::kind::EDNS_FLAG_WITHOUT_EDNS
    pub fn dnssec_ok(&self) -> bool {
        self.dnssec_ok_
    }

    /// Sets whether to set the DO flag in the query.
    ///
    /// See [`dnssec_ok`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// let conf = ClientConfig::new().set_dnssec_ok(true);
    /// assert!(conf.dnssec_ok());
    /// ```
    ///
    /// [`dnssec_ok`]: Self::dnssec_ok
    pub fn set_dnssec_ok(mut self, dnssec_ok: bool) -> Self {
        self.dnssec_ok_ = dnssec_ok;
        self
    }

    /// Returns whether to set the CO flag in the query.
    ///
    /// The CO flag of the `OPT` record asks a server that implements compact denial of existence
    /// to answer a query with the DO flag for a name that does not exist with `NXDOMAIN`, as it
    /// answers a query without the DO flag. A server with compact denial of existence that does
    /// not implement the CO flag still answers `NOERROR`. See [`dnssec_ok`].
    ///
    /// The CO flag needs EDNS: creating a client with this option and [`EDns::Off`] fails with
    /// [`EDNS_FLAG_WITHOUT_EDNS`].
    ///
    /// Default: `false`
    ///
    /// [RFC 9824 section 5.1](https://www.rfc-editor.org/rfc/rfc9824.html#section-5.1)
    ///
    /// [`dnssec_ok`]: Self::dnssec_ok
    /// [`EDNS_FLAG_WITHOUT_EDNS`]: crate::errors::kind::EDNS_FLAG_WITHOUT_EDNS
    pub fn compact_answers_ok(&self) -> bool {
        self.compact_answers_ok_
    }

    /// Sets whether to set the CO flag in the query.
    ///
    /// See [`compact_answers_ok`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// let conf = ClientConfig::new()
    ///     .set_dnssec_ok(true)
    ///     .set_compact_answers_ok(true);
    /// assert!(conf.compact_answers_ok());
    /// ```
    ///
    /// [`compact_answers_ok`]: Self::compact_answers_ok
    pub fn set_compact_answers_ok(mut self, compact_answers_ok: bool) -> Self {
        self.compact_answers_ok_ = compact_answers_ok;
        self
    }

    #[inline]
    pub(crate) fn query_flags(&self) -> Flags {
        Flags::new()
            .with_recursion_desired(self.recursion_ == Recursion::On)
            .with_authentic_data(self.authentic_data_)
            .with_checking_disabled(self.checking_disabled_)
    }

    #[allow(dead_code)] // clients module may be disabled
    #[inline]
    pub(crate) fn check(&self) -> Result<()> {
        if !self.has_nameserver() {
            return kind::NO_NAMESERVERS.into();
        }

        if self.protocol_strategy_ != ProtocolStrategy::Tcp
            && self.query_timeout_.is_some_and(|t| t < QUERY_TIMEOUT_MIN)
        {
            return kind::QUERY_TIMEOUT_TOO_SHORT.into();
        }

        if let EDns::On {
            version: _,
            udp_payload_size,
        } = self.edns_
        {
            if (udp_payload_size as usize) < DNS_MESSAGE_BUFFER_MIN_LENGTH {
                return kind::EDNS_PAYLOAD_SIZE_TOO_SMALL.into();
            }
            if self.buffer_size_ > 0 && (udp_payload_size as usize) > self.buffer_size_ {
                return kind::EDNS_PAYLOAD_SIZE_TOO_LARGE.into();
            }
        } else if self.dnssec_ok_ || self.compact_answers_ok_ {
            return kind::EDNS_FLAG_WITHOUT_EDNS.into();
        } else if !self.edns_options_.is_empty() || self.dns_cookies_ {
            return kind::EDNS_OPTION_WITHOUT_EDNS.into();
        }

        if self.dns_cookies_
            && self
                .edns_options_
                .iter()
                .any(|(code, _)| *code == EdnsOptionCode::COOKIE)
        {
            return kind::COOKIE_OPTION_WITH_DNS_COOKIES.into();
        }

        if self.query_options_len() > EDNS_OPTIONS_MAX_LENGTH {
            return kind::EDNS_OPTIONS_TOO_LONG.into();
        }

        if self.protocol_strategy_ != ProtocolStrategy::Tcp
            && self
                .edns_options_
                .iter()
                .any(|(code, _)| *code == EdnsOptionCode::EDNS_TCP_KEEPALIVE)
        {
            return kind::EDNS_KEEPALIVE_WITHOUT_TCP.into();
        }

        Ok(())
    }

    /// Returns the size (in bytes) of client's internal buffer.
    ///
    /// *rsdns* clients allocate a buffer for reception of incoming messages. The buffer is
    /// allocated once, at the time of client creation, and reused throughout the whole lifetime of
    /// the client.
    ///
    /// Note that the buffer is used for both UDP and TCP exchanges. Hence, it must be large enough
    /// to accommodate any DNS response sent over UDP, and a large DNS response, which would
    /// possibly be truncated due to DNS-over-UDP message size constraints.
    ///
    /// The default buffer size is `65535` bytes, which is the maximal message size in
    /// DNS-over-TCP protocol. Moreover, the minimal buffer size is `512` bytes to accommodate
    /// any message in DNS-over-UDP basic protocol.
    ///
    /// It is possible to avoid allocation of an internal buffer by setting its size to `0`.
    /// A client can be used without the internal buffer via methods that accept an external
    /// buffer (e.g. [`Client::query_raw`]).
    ///
    /// Default: `65535`
    ///
    /// - [RFC 1035 section 2.3.4](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)
    /// - [RFC 1035 section 4.2.2](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.2.2)
    ///
    /// [`Client::query_raw`]: crate::clients::tokio::Client::query_raw
    #[inline]
    pub fn buffer_size(&self) -> usize {
        self.buffer_size_
    }

    /// Sets the size (in bytes) of client's internal buffer.
    ///
    /// See [`buffer_size`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// let mut conf = ClientConfig::new();
    /// assert_eq!(conf.buffer_size(), 65535);
    ///
    /// conf = conf.set_buffer_size(4096);
    /// assert_eq!(conf.buffer_size(), 4096);
    ///
    /// // to disable internal buffer allocation, set buffer size to 0
    /// conf = conf.set_buffer_size(0);
    /// assert_eq!(conf.buffer_size(), 0);
    ///
    /// // otherwise, minimal buffer size is 512 bytes
    /// conf = conf.set_buffer_size(64);
    /// assert_eq!(conf.buffer_size(), 512);
    /// ```
    ///
    /// [`buffer_size`]: Self::buffer_size
    #[inline]
    pub fn set_buffer_size(mut self, buffer_size: usize) -> Self {
        self.buffer_size_ = if buffer_size > 0 {
            buffer_size.max(DNS_MESSAGE_BUFFER_MIN_LENGTH)
        } else {
            0
        };
        self
    }

    /// Returns the EDNS configuration.
    ///
    /// Specifies if to send the `OPT` pseudo-record in the query.
    /// When enabled, an `OPT` pseudo-record is sent with specified parameters.
    ///
    /// See [`Client::query_raw`] for more information.
    ///
    /// Default: `EDns::On { version: 0, udp_payload_size: 1232 }`
    ///
    /// [`Client::query_raw`]: crate::clients::tokio::Client::query_raw
    pub fn edns(&self) -> EDns {
        self.edns_
    }

    /// Sets the EDNS configuration.
    ///
    /// See [`edns`] for more information.
    ///
    /// [`edns`]: Self::edns
    pub fn set_edns(mut self, edns: EDns) -> Self {
        self.edns_ = edns;
        self
    }

    /// Returns the EDNS options that the `OPT` record of a query carries, in their order.
    ///
    /// A client sends the code and the data of each option as they are: build the data of an
    /// edns-client-subnet option with [`ClientSubnet::query_data`]. A server may answer an option
    /// with one of its own: read it from the response of [`Client::query_raw`].
    ///
    /// The options need EDNS: creating a client with options and [`EDns::Off`] fails with
    /// [`EDNS_OPTION_WITHOUT_EDNS`]. Creating a client with options of more than 65253 octets, each
    /// counted with its code and length, fails with [`EDNS_OPTIONS_TOO_LONG`], as a query for the
    /// longest name would not fit in a message. With [`dns_cookies`] the limit is 44 octets lower,
    /// the length of the longest COOKIE option. Creating a client with the edns-tcp-keepalive option
    /// and a protocol strategy other than [`ProtocolStrategy::Tcp`] fails with
    /// [`EDNS_KEEPALIVE_WITHOUT_TCP`], as
    /// [RFC 7828 section 3.2.1](https://www.rfc-editor.org/rfc/rfc7828.html#section-3.2.1)
    /// forbids the option in a query over UDP.
    ///
    /// Default: none
    ///
    /// [RFC 6891 section 6.1.2](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.2)
    ///
    /// [`ClientSubnet::query_data`]: crate::records::options::ClientSubnet::query_data
    /// [`Client::query_raw`]: crate::clients::tokio::Client::query_raw
    /// [`EDNS_OPTION_WITHOUT_EDNS`]: crate::errors::kind::EDNS_OPTION_WITHOUT_EDNS
    /// [`EDNS_OPTIONS_TOO_LONG`]: crate::errors::kind::EDNS_OPTIONS_TOO_LONG
    /// [`EDNS_KEEPALIVE_WITHOUT_TCP`]: crate::errors::kind::EDNS_KEEPALIVE_WITHOUT_TCP
    /// [`dns_cookies`]: Self::dns_cookies
    pub fn edns_options(&self) -> impl Iterator<Item = EdnsOption<'_>> + Clone {
        self.edns_options_
            .iter()
            .map(|(code, data)| EdnsOption { code: *code, data })
    }

    /// Sets the EDNS options that the `OPT` record of a query carries.
    ///
    /// See [`edns_options`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::{clients::ClientConfig, records::{EdnsOption, EdnsOptionCode}};
    /// let nsid = EdnsOption {
    ///     code: EdnsOptionCode::NSID,
    ///     data: &[],
    /// };
    /// let conf = ClientConfig::new().set_edns_options([nsid]);
    /// assert_eq!(conf.edns_options().collect::<Vec<_>>(), [nsid]);
    /// ```
    ///
    /// [`edns_options`]: Self::edns_options
    pub fn set_edns_options<'a>(
        mut self,
        options: impl IntoIterator<Item = EdnsOption<'a>>,
    ) -> Self {
        self.edns_options_ = options
            .into_iter()
            .map(|o| (o.code, o.data.to_vec()))
            .collect();
        self
    }

    /// Returns whether to send and check DNS cookies.
    ///
    /// A client sends a COOKIE option in every query: a client cookie of 64 random bits, followed
    /// by the server cookie of the last reply that carried one. Until a server cookie arrives, every
    /// query carries a new client cookie. A TCP connection that leaves from another local address
    /// than the UDP socket keeps cookies of its own, and starts anew when its address changes. When
    /// a reply to a query without a server cookie carries no COOKIE option, the server does not
    /// support cookies, and the client sends no COOKIE option for five minutes.
    ///
    /// A client drops a reply whose COOKIE option is malformed, runs past the OPT record or holds
    /// another client cookie. Over UDP the client waits for another reply, and over TCP the query
    /// fails with [`UNEXPECTED_RESPONSE`]. A truncated reply over UDP leads on to TCP unchecked,
    /// unless the protocol strategy forbids TCP.
    ///
    /// A client treats a reply that it cannot read as far as its COOKIE option as a reply without
    /// one, but does not stop sending cookies after it.
    ///
    /// A reply without a COOKIE option to a query that carried a server cookie may be forged, or
    /// come from a forwarder that answers from its cache without cookies, or from a server that
    /// stopped sending them. Over UDP the client drops it and goes on over TCP, where an off-path
    /// attacker cannot forge a reply. Over TCP the client takes it and forgets the server cookie.
    /// When the protocol strategy forbids TCP, the client forgets the server cookie and keeps
    /// waiting for a reply with the cookie. Once the [`query_timeout`] passes, it sends the query
    /// again with a new client cookie alone, and takes a reply without a COOKIE option to it. With
    /// no [`query_timeout`] the query fails with [`QUERY_TIMEOUT`].
    ///
    /// When a server answers `BADCOOKIE`, the client sends the query again with the new server
    /// cookie. Over UDP it does so once, and on a second `BADCOOKIE` it goes on over TCP, unless the
    /// protocol strategy forbids TCP. Over TCP it does so once. The last reply is the response.
    ///
    /// Cookies need EDNS: creating a client with cookies and [`EDns::Off`] fails with
    /// [`EDNS_OPTION_WITHOUT_EDNS`], and with a COOKIE option in [`edns_options`] with
    /// [`COOKIE_OPTION_WITH_DNS_COOKIES`].
    ///
    /// Default: `false`
    ///
    /// [RFC 7873 section 5](https://www.rfc-editor.org/rfc/rfc7873.html#section-5),
    /// [RFC 9018 section 3](https://www.rfc-editor.org/rfc/rfc9018.html#section-3)
    ///
    /// [`UNEXPECTED_RESPONSE`]: crate::errors::kind::UNEXPECTED_RESPONSE
    /// [`QUERY_TIMEOUT`]: crate::errors::kind::QUERY_TIMEOUT
    /// [`query_timeout`]: Self::query_timeout
    /// [`EDNS_OPTION_WITHOUT_EDNS`]: crate::errors::kind::EDNS_OPTION_WITHOUT_EDNS
    /// [`COOKIE_OPTION_WITH_DNS_COOKIES`]: crate::errors::kind::COOKIE_OPTION_WITH_DNS_COOKIES
    /// [`edns_options`]: Self::edns_options
    pub fn dns_cookies(&self) -> bool {
        self.dns_cookies_
    }

    /// Sets whether to send and check DNS cookies.
    ///
    /// See [`dns_cookies`] for more information.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use rsdns::clients::ClientConfig;
    /// let conf = ClientConfig::new().set_dns_cookies(true);
    /// assert!(conf.dns_cookies());
    /// ```
    ///
    /// [`dns_cookies`]: Self::dns_cookies
    pub fn set_dns_cookies(mut self, dns_cookies: bool) -> Self {
        self.dns_cookies_ = dns_cookies;
        self
    }

    #[inline]
    pub(crate) fn query_options_len(&self) -> usize {
        let cookie_len = if self.dns_cookies_ {
            COOKIE_OPTION_MAX_LENGTH
        } else {
            0
        };
        let options_len: usize = self
            .edns_options_
            .iter()
            .map(|(_, data)| 4 + data.len())
            .sum();
        options_len + cookie_len
    }

    fn ipv4_unspecified() -> SocketAddr {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    }

    fn ipv6_unspecified() -> SocketAddr {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            nameserver_: Self::ipv4_unspecified(),
            bind_addr_: Self::ipv4_unspecified(),
            #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
            interface_: InterfaceName::default(),
            query_lifetime_: Duration::from_secs(10),
            query_timeout_: Some(Duration::from_secs(2)),
            protocol_strategy_: ProtocolStrategy::Udp,
            recursion_: Recursion::On,
            authentic_data_: false,
            checking_disabled_: false,
            dnssec_ok_: false,
            compact_answers_ok_: false,
            buffer_size_: DNS_MESSAGE_MAX_LENGTH,
            edns_: EDns::On {
                version: 0,
                udp_payload_size: 1232,
            },
            edns_options_: Vec::new(),
            dns_cookies_: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Checks that a query timeout shorter than 1 ms is rejected when queries
    // go over UDP, simulating timeouts that end before an answer can arrive,
    // and accepted with the TCP strategy, which does not use it.
    #[test]
    fn test_check_query_timeout() {
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)));
        let check = |strategy, timeout| {
            conf.clone()
                .set_protocol_strategy(strategy)
                .set_query_timeout(timeout)
                .check()
        };

        // zero and just under 1 ms are rejected with UDP first and with UDP only
        for strategy in [ProtocolStrategy::Udp, ProtocolStrategy::NoTcp] {
            for timeout in [Duration::ZERO, Duration::from_micros(999)] {
                let res = check(strategy, Some(timeout));
                assert!(matches!(res, Err(e) if e.kind() == kind::QUERY_TIMEOUT_TOO_SHORT));
            }
        }

        // 1 ms and no timeout pass
        assert!(check(ProtocolStrategy::Udp, Some(QUERY_TIMEOUT_MIN)).is_ok());
        assert!(check(ProtocolStrategy::Udp, None).is_ok());

        // the TCP strategy takes any timeout
        assert!(check(ProtocolStrategy::Tcp, Some(Duration::ZERO)).is_ok());
    }

    // Checks that the DO flag is rejected without EDNS, simulating a
    // configuration that asks for DNSSEC records but sends no OPT record to
    // carry the request, and accepted with it.
    #[test]
    fn test_check_dnssec_ok() {
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)));

        // the DO flag is off by default, with EDNS on
        assert!(!conf.dnssec_ok());
        assert!(conf.check().is_ok());

        // the DO flag with EDNS passes
        assert!(conf.clone().set_dnssec_ok(true).check().is_ok());

        // the DO flag without EDNS fails, and EDNS off alone passes
        let off = conf.set_edns(EDns::Off);
        let res = off.clone().set_dnssec_ok(true).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_FLAG_WITHOUT_EDNS));
        assert!(off.check().is_ok());
    }

    // Checks that the CO flag is rejected without EDNS, simulating a
    // configuration that asks for NXDOMAIN but sends no OPT record to carry
    // the request, and accepted with it, with or without the DO flag.
    #[test]
    fn test_check_compact_answers_ok() {
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)));

        // the CO flag is off by default
        assert!(!conf.compact_answers_ok());

        // the CO flag with EDNS passes, alone and with the DO flag
        let co = conf.set_compact_answers_ok(true);
        assert!(co.check().is_ok());
        assert!(co.clone().set_dnssec_ok(true).check().is_ok());

        // the CO flag without EDNS fails
        let res = co.set_edns(EDns::Off).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_FLAG_WITHOUT_EDNS));
    }

    // Checks that EDNS options are rejected without EDNS and when a query
    // for the longest name would not fit them in a message. Simulates a
    // configuration that sends options with EDNS off, and options of the
    // longest length and of one octet more.
    #[test]
    fn test_check_edns_options() {
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)));
        let option = |data| EdnsOption {
            code: EdnsOptionCode::PADDING,
            data,
        };

        // no options by default, and options with EDNS pass
        assert_eq!(conf.edns_options().count(), 0);
        let nsid = conf.clone().set_edns_options([option(b"")]);
        assert!(nsid.check().is_ok());

        // options without EDNS fail
        let res = nsid.set_edns(EDns::Off).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_OPTION_WITHOUT_EDNS));

        // 65253 octets of options pass, in one option or in two
        let data = vec![0u8; EDNS_OPTIONS_MAX_LENGTH];
        let longest = conf.clone().set_edns_options([option(&data[4..])]);
        assert!(longest.check().is_ok());
        let two = conf
            .clone()
            .set_edns_options([option(&data[8..]), option(b"")]);
        assert!(two.check().is_ok());

        // an octet more fails
        let data = vec![0u8; EDNS_OPTIONS_MAX_LENGTH + 1];
        let res = conf.set_edns_options([option(&data[4..])]).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_OPTIONS_TOO_LONG));
    }

    // Checks that DNS cookies need EDNS, exclude a COOKIE option of the
    // caller, and count the longest COOKIE option in the length of the
    // options. Simulates cookies with EDNS off, with a COOKIE option, and
    // with options that leave room for the longest COOKIE option or one
    // octet less.
    #[test]
    fn test_check_dns_cookies() {
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)));
        let option = |code, data| EdnsOption { code, data };

        // off by default, and on with EDNS pass
        assert!(!conf.dns_cookies());
        let cookies = conf.clone().set_dns_cookies(true);
        assert!(cookies.check().is_ok());

        // cookies without EDNS fail
        let res = cookies.clone().set_edns(EDns::Off).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_OPTION_WITHOUT_EDNS));

        // cookies with a COOKIE option of the caller fail
        let cookie = option(EdnsOptionCode::COOKIE, &[1; 8]);
        let res = cookies.clone().set_edns_options([cookie]).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::COOKIE_OPTION_WITH_DNS_COOKIES));

        // options that leave room for the longest COOKIE option pass
        let data = vec![0u8; EDNS_OPTIONS_MAX_LENGTH - COOKIE_OPTION_MAX_LENGTH];
        let padding = option(EdnsOptionCode::PADDING, &data[4..]);
        let room = cookies.clone().set_edns_options([padding]);
        assert!(room.check().is_ok());

        // an octet more fails with cookies, and passes without
        let data = vec![0u8; EDNS_OPTIONS_MAX_LENGTH - COOKIE_OPTION_MAX_LENGTH + 1];
        let padding = option(EdnsOptionCode::PADDING, &data[4..]);
        let res = cookies.set_edns_options([padding]).check();
        assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_OPTIONS_TOO_LONG));
        assert!(conf.set_edns_options([padding]).check().is_ok());
    }

    // Checks that the edns-tcp-keepalive option is rejected unless queries
    // go over TCP alone. Simulates the option with each protocol strategy.
    #[test]
    fn test_check_edns_keepalive() {
        let keepalive = EdnsOption {
            code: EdnsOptionCode::EDNS_TCP_KEEPALIVE,
            data: b"",
        };
        let conf = ClientConfig::with_nameserver(SocketAddr::from(([127, 0, 0, 1], 53)))
            .set_edns_options([keepalive]);

        // UDP first and UDP only reject the option
        for strategy in [ProtocolStrategy::Udp, ProtocolStrategy::NoTcp] {
            let res = conf.clone().set_protocol_strategy(strategy).check();
            assert!(matches!(res, Err(e) if e.kind() == kind::EDNS_KEEPALIVE_WITHOUT_TCP));
        }

        // TCP takes it
        let tcp = conf.set_protocol_strategy(ProtocolStrategy::Tcp);
        assert!(tcp.check().is_ok());
    }

    // Checks the header flags of a query for each setting of recursion, AD
    // and CD, the default configuration first.
    #[test]
    fn test_query_flags() {
        // by default a query sets RD alone
        let conf = ClientConfig::new();
        assert!(!conf.authentic_data());
        assert!(!conf.checking_disabled());
        assert_eq!(u16::from(conf.query_flags()), 0x0100);

        // AD and CD are set on request, each in its own bit
        let flags = conf.clone().set_authentic_data(true).query_flags();
        assert_eq!(u16::from(flags), 0x0120);
        let flags = conf.clone().set_checking_disabled(true).query_flags();
        assert_eq!(u16::from(flags), 0x0110);

        // recursion off leaves AD and CD as they are
        let flags = conf
            .set_recursion(Recursion::Off)
            .set_authentic_data(true)
            .set_checking_disabled(true)
            .query_flags();
        assert_eq!(u16::from(flags), 0x0030);
    }
}
