#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
use {
    rsdns::records::{Class, RecordSet, data::A},
    std::{
        net::{IpAddr, SocketAddr, ToSocketAddrs},
        str::FromStr,
    },
};

#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
const HOSTNAME: &str = "a.gtld-servers.net";

#[cfg(all(
    feature = "net-std",
    not(any(feature = "net-tokio", feature = "net-smol"))
))]
use rsdns::clients::ClientConfig;
#[cfg(all(feature = "net-smol", not(feature = "net-tokio")))]
use rsdns::clients::{ClientConfig, smol::Client};
#[cfg(feature = "net-tokio")]
use rsdns::clients::{ClientConfig, tokio::Client};

#[cfg(any(feature = "net-tokio", feature = "net-smol", feature = "net-std"))]
fn check_rrset(rrset: &RecordSet<A>) {
    let ip_addrs: Vec<IpAddr> = (HOSTNAME, 53)
        .to_socket_addrs()
        .unwrap()
        .map(|sa| sa.ip())
        .collect();

    assert!(ip_addrs.is_empty() || !rrset.rdata.is_empty());
    if !ip_addrs.is_empty() {
        for rdata in &rrset.rdata {
            let addr = rdata.address;
            assert!(ip_addrs.iter().any(|ipa| *ipa == addr));
        }
    }
}

#[cfg(any(feature = "net-tokio", feature = "net-smol"))]
async fn test_async_query_rrset() {
    let config = ClientConfig::with_nameserver(SocketAddr::from_str("8.8.8.8:53").unwrap());
    let mut client = Client::new(config).await.unwrap();
    let rrset = client.query_rrset::<A>(HOSTNAME, Class::IN).await.unwrap();
    check_rrset(&rrset);
}

// Exercises query_rrset of an async client on a type that its RFC defines in
// class IN alone. Simulates a query of A in class CH, which fails before a
// query is sent: the nameserver is a closed port of the loopback, so a sent
// query would fail with another error.
#[cfg(any(feature = "net-tokio", feature = "net-smol"))]
async fn test_async_query_rrset_class_specific_type() {
    // a client of a nameserver that does not answer
    let config = ClientConfig::with_nameserver(SocketAddr::from_str("127.0.0.1:9").unwrap());
    let mut client = Client::new(config).await.unwrap();

    // A of class CH fails with UNSUPPORTED_CLASS
    let res = client.query_rrset::<A>("example.com", Class::CH).await;
    assert!(matches!(res, Err(e) if e.kind() == rsdns::errors::kind::UNSUPPORTED_CLASS));
}

#[cfg(all(
    feature = "net-std",
    not(any(feature = "net-tokio", feature = "net-smol"))
))]
fn test_sync_query_rrset() {
    let config = ClientConfig::with_nameserver(SocketAddr::from_str("8.8.8.8:53").unwrap());
    let mut client = rsdns::clients::std::Client::new(config).unwrap();
    let rrset = client.query_rrset::<A>(HOSTNAME, Class::IN).unwrap();
    check_rrset(&rrset);
}

#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_query_rrset() {
    test_async_query_rrset().await
}

#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_query_rrset_spawn() {
    let handle = tokio::spawn(async { test_async_query_rrset().await });
    handle.await.unwrap()
}

#[cfg(all(feature = "net-smol", not(feature = "net-tokio")))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_query_rrset() {
    smol::block_on(async { test_async_query_rrset().await })
}

#[cfg(feature = "net-tokio")]
#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_query_rrset_class_specific_type() {
    test_async_query_rrset_class_specific_type().await
}

#[cfg(all(feature = "net-smol", not(feature = "net-tokio")))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_query_rrset_class_specific_type() {
    smol::block_on(async { test_async_query_rrset_class_specific_type().await })
}

#[cfg(all(feature = "net-smol", not(feature = "net-tokio")))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_query_rrset_spawn() {
    smol::block_on(async {
        let handle = smol::spawn(async { test_async_query_rrset().await });
        handle.await
    })
}

#[cfg(all(
    feature = "net-std",
    not(any(feature = "net-tokio", feature = "net-smol"))
))]
#[test]
#[cfg_attr(miri, ignore)]
fn test_query_rrset() {
    test_sync_query_rrset()
}
