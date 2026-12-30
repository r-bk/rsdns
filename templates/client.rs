use proc_macro2::TokenStream;
use quote::{format_ident, quote};

pub fn render(crate_name: &str, is_async: bool) -> TokenStream {
    let module = format_ident!("{}", super::dashes_to_underscores(crate_name));
    let struct_doc_lines: Vec<String> = if is_async {
        vec![
            format!(
                " Asynchronous client for the [`{}`] async runtime.",
                crate_name
            ),
            String::new(),
            format!(" [`{0}`]: https://docs.rs/{0}", crate_name),
        ]
    } else {
        vec![
            " Synchronous client implemented with [`std::net`].".into(),
            String::new(),
            " [`std::net`]: https://doc.rust-lang.org/std/net".into(),
        ]
    };
    let async_kw = is_async.then(|| quote!(async));
    let await_kw = is_async.then(|| quote!(.await));

    quote! {
        use crate::{
            clients::{
                #module::ClientImpl,
                config::ClientConfig,
            },
            records::{data::RData, Class, RecordSet, Type},
            Result
        };

        #(#[doc = #struct_doc_lines])*
        pub struct Client {
            internal: ClientImpl,
        }

        impl Client {
            /// Creates a new instance of [`Client`] with specified configuration.
            #[inline(always)]
            pub #async_kw fn new(conf: ClientConfig) -> Result<Self> {
                conf.check()?;
                Ok(Self {
                    internal: ClientImpl::new(conf) #await_kw ?,
                })
            }

            /// Returns the client configuration.
            #[inline(always)]
            pub fn config(&self) -> &ClientConfig {
                self.internal.config()
            }

            /// Issues a DNS query and writes the response into caller-owned buffer.
            ///
            /// This method gives the control over buffer management to the caller.
            /// The response message is written into `buf` and its length is returned in the result.
            ///
            /// See the [`message::reader`] module for ways to parse the received response.
            ///
            /// # Buffer size and EDNS
            ///
            /// The minimum size of `buf` is 512 bytes.
            /// When EDNS is enabled, the UDP payload size sent in the `OPT` record is the minimum between
            /// `udp_payload_size` configured in [`ClientConfig::edns`] and the size of `buf`.
            ///
            /// [`message::reader`]: crate::message::reader
            #[inline(always)]
            pub #async_kw fn query_raw(&mut self, qname: &str, qtype: Type, qclass: Class, buf: &mut [u8]) -> Result<usize> {
                self.internal.query_raw(qname, qtype, qclass, buf) #await_kw
            }

            /// Issues a DNS query and returns the resulting [`RecordSet`].
            ///
            /// Usually the resulting record set will belong to the domain name specified in `qname`.
            /// However, if `qname` has a [`CNAME`] record, the record set will belong to `qname`'s
            /// canonical name. See [`RecordSet::from_msg`] for *CNAME flattening* description.
            ///
            /// This method allows data-type queries only.
            /// For meta-queries (e.g. [`Type::ANY`]) use [`query_raw`].
            ///
            /// Fails with [`UNSUPPORTED_CLASS`] if `qclass` is not a data class,
            /// or if *rsdns* does not read the data of the record type in `qclass`,
            /// see [`Type::is_read_in`].
            ///
            /// This method allocates.
            ///
            /// [`CNAME`]: crate::records::data::Cname
            /// [`query_raw`]: Self::query_raw
            /// [`UNSUPPORTED_CLASS`]: crate::errors::kind::UNSUPPORTED_CLASS
            pub #async_kw fn query_rrset<D: RData>(&mut self, qname: &str, qclass: Class) -> Result<RecordSet<D>> {
                self.internal.query_rrset(qname, qclass) #await_kw
            }
        }
    }
}
