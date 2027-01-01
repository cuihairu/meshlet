//! Fixed-target proxies for local services. The caller owns the listener and must
//! verify overlay ingress and peer identity, and cancel active tasks on revocation.
use bytes::Bytes;
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Empty};
use hyper::{
    body::Incoming,
    header::{self, HeaderName},
    HeaderMap, Method, Request, Response, StatusCode, Uri,
};
use hyper_util::rt::TokioIo;
use meshlet_domain::Ipv4Cidr;

mod config;
pub use config::{
    AccessMode, ProxyConfig, ProxyOwner, ProxyPeer, ProxyRegistry, ProxyStatus, ProxyView,
    PROXY_FILE,
};
use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{
    rustls::{self, pki_types::ServerName},
    TlsConnector,
};

#[derive(Clone, Debug)]
pub enum Access {
    AllMesh,
    Allowlist(Vec<Ipv4Cidr>),
}
impl Access {
    pub fn allowlist(entries: &[String]) -> io::Result<Self> {
        entries
            .iter()
            .map(|entry| {
                let value = entry.trim();
                let cidr = match value.parse::<Ipv4Addr>() {
                    Ok(ip) => Ipv4Cidr::new(ip, 32),
                    Err(_) => value.parse(),
                };
                cidr.map_err(|_| io::Error::other("expected an IPv4 address or network CIDR"))
            })
            .collect::<io::Result<_>>()
            .map(Self::Allowlist)
    }
    fn permits(&self, ip: Ipv4Addr) -> bool {
        match self {
            Self::AllMesh => true,
            Self::Allowlist(nets) => nets.iter().any(|net| net.contains(ip)),
        }
    }
}

#[derive(Clone)]
pub struct Proxy {
    access: Access,
    host: String,
    port: u16,
    http: Option<hyper::http::uri::Authority>,
    tls: Option<TlsConnector>,
}

impl Proxy {
    /// TCP accepts an authority with a mandatory port. HTTP accepts only an origin.
    pub fn new(access: Access, kind: &str, target: &str) -> io::Result<Self> {
        let invalid = || io::Error::other("invalid fixed proxy target");
        if target.contains(['@', '#', '?', '\\', '%']) {
            return Err(invalid());
        }
        let (authority, default_port, secure) = match kind {
            "tcp" => (
                target
                    .parse::<hyper::http::uri::Authority>()
                    .map_err(|_| invalid())?,
                None,
                false,
            ),
            "http" => {
                let uri = target.parse::<Uri>().map_err(|_| invalid())?;
                if uri.path() != "/" {
                    return Err(invalid());
                }
                let port = match uri.scheme_str() {
                    Some("http") => 80,
                    Some("https") => 443,
                    _ => return Err(invalid()),
                };
                (
                    uri.authority().ok_or_else(invalid)?.clone(),
                    Some(port),
                    port == 443,
                )
            }
            _ => return Err(invalid()),
        };
        let host = authority.host();
        if host.is_empty() || (authority.as_str() != host && authority.port_u16().is_none()) {
            return Err(invalid());
        }
        let port = authority
            .port_u16()
            .or(default_port)
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?;
        let host = host.trim_matches(['[', ']']).to_owned();
        ServerName::try_from(host.clone()).map_err(|_| invalid())?;
        if host.parse::<std::net::IpAddr>().is_ok_and(|addr| {
            let addr = addr.to_canonical();
            addr.is_unspecified() || addr.is_multicast() || addr == Ipv4Addr::BROADCAST
        }) {
            return Err(invalid());
        }
        let tls = if secure {
            let provider = rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(rustls::RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
                .with_no_client_auth();
            Some(TlsConnector::from(Arc::new(config)))
        } else {
            None
        };
        Ok(Self {
            access,
            host,
            port,
            http: default_port.map(|_| authority),
            tls,
        })
    }

    pub fn points_to(&self, ip: Ipv4Addr, port: u16) -> bool {
        self.port == port
            && self
                .host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|addr| addr.to_canonical() == ip)
    }

    /// `verified_peer` is None unless the data plane attests the source of this socket.
    /// One HTTP request per connection so a subsequent request always re-enters the ACL.
    pub async fn serve(
        &self,
        mut client: TcpStream,
        verified_peer: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let source = client.peer_addr()?.ip();
        if !verified_peer.is_some_and(|ip| source == ip && self.access.permits(ip)) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let local = client.local_addr()?;
        let dial = || async {
            let addresses: Vec<_> = tokio::net::lookup_host((self.host.as_str(), self.port))
                .await?
                .collect();
            if addresses.is_empty() {
                return Err(io::ErrorKind::NotFound.into());
            }
            if addresses.iter().any(|addr| {
                let ip = addr.ip().to_canonical();
                ip.is_unspecified()
                    || ip.is_multicast()
                    || (ip == local.ip().to_canonical() && addr.port() == local.port())
            }) {
                return Err(io::Error::other("recursive or invalid proxy target"));
            }
            // Use this exact validated resolution, including IPv4 fallback for
            // dual-stack hosts; never resolve a hostname again after validation.
            TcpStream::connect(addresses.as_slice()).await
        };
        let Some(authority) = &self.http else {
            let mut upstream = timeout(Duration::from_secs(10), dial()).await??;
            tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            return Ok(());
        };
        // Keep the upstream driver scoped to this downstream connection, including
        // while the response body streams. Dropping this future aborts the driver.
        let drivers = std::sync::Mutex::new(tokio::task::JoinSet::new());
        let service = hyper::service::service_fn(|mut req: Request<Incoming>| async {
            let uri = req.uri();
            if req.method() == Method::CONNECT
                || uri.authority().is_some()
                || uri.scheme().is_some()
                || !uri.path().starts_with('/')
                || uri.path().starts_with("//")
                || uri.path().contains('\\')
                || req.headers().contains_key(header::UPGRADE)
            {
                return Ok::<_, std::convert::Infallible>(error(StatusCode::BAD_REQUEST));
            }
            strip(req.headers_mut());
            req.headers_mut().insert(
                header::HOST,
                header::HeaderValue::from_str(authority.as_str()).expect("validated authority"),
            );
            let open = async {
                let stream = dial().await?;
                if let Some(tls) = &self.tls {
                    let name = ServerName::try_from(self.host.clone()).map_err(io::Error::other)?;
                    handshake(tls.connect(name, stream).await?, &drivers).await
                } else {
                    handshake(stream, &drivers).await
                }
            };
            let Ok(Ok(mut sender)) = timeout(Duration::from_secs(10), open).await else {
                return Ok(error(StatusCode::BAD_GATEWAY));
            };
            let mut resp = match timeout(Duration::from_secs(300), sender.send_request(req)).await {
                Ok(Ok(response)) => response,
                Ok(Err(_)) => return Ok(error(StatusCode::BAD_GATEWAY)),
                Err(_) => return Ok(error(StatusCode::GATEWAY_TIMEOUT)),
            };
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                return Ok(error(StatusCode::BAD_GATEWAY));
            }
            strip(resp.headers_mut());
            Ok(resp.map(BodyExt::boxed_unsync))
        });
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15))
            .serve_connection(TokioIo::new(client), service)
            .await
            .map_err(io::Error::other)
    }
}

async fn handshake<T: AsyncRead + AsyncWrite + Send + Unpin + 'static>(
    stream: T,
    drivers: &std::sync::Mutex<tokio::task::JoinSet<()>>,
) -> io::Result<hyper::client::conn::http1::SendRequest<Incoming>> {
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    drivers.lock().expect("driver lock").spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

fn error(code: StatusCode) -> Response<UnsyncBoxBody<Bytes, hyper::Error>> {
    let mut resp = Response::new(Empty::new().map_err(|never| match never {}).boxed_unsync());
    *resp.status_mut() = code;
    resp
}

fn strip(headers: &mut HeaderMap) {
    let extra: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|c| *c == b','))
        .filter_map(|v| HeaderName::from_bytes(v.trim_ascii()).ok())
        .collect();
    for name in extra {
        headers.remove(name);
    }
    let remove: Vec<_> = headers
        .keys()
        .filter(|name| {
            matches!(
                name.as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "forwarded"
                    | "x-real-ip"
            ) || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in remove {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    const LOCAL: Option<Ipv4Addr> = Some(Ipv4Addr::LOCALHOST);
    async fn listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }
    async fn pair() -> (TcpStream, TcpStream) {
        let entry = listener().await;
        let client = TcpStream::connect(entry.local_addr().unwrap())
            .await
            .unwrap();
        (client, entry.accept().await.unwrap().0)
    }
    #[test]
    fn validate() {
        assert!(Access::allowlist(&["10.1.2.3/33".into()]).is_err());
        let acl = Access::allowlist(&["10.1.2.3".into(), "10.2.0.0/16".into()]).unwrap();
        assert!(acl.permits(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(acl.permits(Ipv4Addr::new(10, 2, 2, 3)));
        assert!(!acl.permits(Ipv4Addr::new(10, 1, 2, 4)));
        for target in [
            "https://x:0",
            "https://x:99999",
            "http://user@host",
            "http://x/path",
            "ftp://x",
            "http://0.0.0.0:3000",
            "http://[::ffff:0.0.0.0]:3000",
            "http://224.0.0.1:8080",
        ] {
            assert!(
                Proxy::new(Access::AllMesh, "http", target).is_err(),
                "{target}"
            );
        }
        Proxy::new(acl, "http", "https://oneapi.example.com").unwrap();
    }
    #[tokio::test]
    async fn denied_before_dial() {
        let upstream = listener().await;
        for (acl, peer) in [
            (Access::AllMesh, None),
            (Access::Allowlist(vec![]), LOCAL),
            (Access::AllMesh, Some(Ipv4Addr::new(10, 1, 2, 3))),
        ] {
            let proxy =
                Proxy::new(acl, "tcp", &upstream.local_addr().unwrap().to_string()).unwrap();
            let (_client, socket) = pair().await;
            assert_eq!(
                proxy.serve(socket, peer).await.unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        assert!(timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err());
    }
    #[tokio::test]
    async fn tcp_forwards_both_directions_and_half_close() {
        timeout(Duration::from_secs(4), async {
            let upstream = listener().await;
            let proxy = Proxy::new(
                Access::AllMesh,
                "tcp",
                &upstream.local_addr().unwrap().to_string(),
            )
            .unwrap();
            let (mut client, socket) = pair().await;
            let task = tokio::spawn(async move { proxy.serve(socket, LOCAL).await });
            let mut server = upstream.accept().await.unwrap().0;
            client.write_all(b"hello").await.unwrap();
            client.shutdown().await.unwrap();
            let mut buf = Vec::new();
            server.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"hello");
            server.write_all(b"reply").await.unwrap();
            server.shutdown().await.unwrap();
            buf.clear();
            client.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"reply");
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reject_tunnels_and_absolute_targets_before_dial() {
        let upstream = listener().await;
        for request in [
            "CONNECT bad.test:80",
            "GET http://bad.test/",
            "GET //bad.test/path",
        ] {
            let proxy = Proxy::new(
                Access::AllMesh,
                "http",
                &format!("http://{}", upstream.local_addr().unwrap()),
            )
            .unwrap();
            let (mut client, socket) = pair().await;
            let task = tokio::spawn(async move { proxy.serve(socket, LOCAL).await });
            client
                .write_all(format!("{request} HTTP/1.1\r\nHost: fake\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut buf = Vec::new();
            timeout(Duration::from_secs(3), client.read_to_end(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(buf.starts_with(b"HTTP/1.1 400"));
            task.await.unwrap().unwrap();
        }
        assert!(timeout(Duration::from_millis(100), upstream.accept())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn streaming() {
        timeout(Duration::from_secs(5), async {
            let upstream = listener().await;
            let addr = upstream.local_addr().unwrap();
            let proxy = Proxy::new(
                Access::allowlist(&["127.0.0.1".into()]).unwrap(),
                "http",
                &format!("http://{addr}"),
            )
            .unwrap();
            let (mut client, socket) = pair().await;
            let task = tokio::spawn(async move { proxy.serve(socket, LOCAL).await });
            let request = concat!(
                "POST /v1/chat/completions?q=test HTTP/1.1\r\nHost: bogus\r\n",
                "Authorization: Bearer test\r\nX-Forwarded-For: fake\r\n",
                "Connection: x-test\r\nX-Test: fake\r\nContent-Length: 2\r\n\r\n{}"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let mut server = upstream.accept().await.unwrap().0;
            let mut buf = vec![];
            while !buf.ends_with(b"\r\n\r\n{}") {
                buf.push(server.read_u8().await.unwrap());
            }
            let req = String::from_utf8(buf).unwrap().to_lowercase();
            assert!(req.contains("/v1/chat/completions?q=test"));
            assert!(req.contains(&format!("host: {addr}")));
            assert!(req.contains("authorization: bearer test"));
            assert!(!req.contains("fake"));
            server
                .write_all(
                    concat!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n",
                        "Connection: close\r\n\r\ndata: hello\n\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut buf = vec![];
            while !buf.ends_with(b"data: hello\n\n") {
                buf.push(client.read_u8().await.unwrap());
            }
            drop(client);
            // Disconnect must cancel the server side even though the upstream
            // SSE producer has not ended the stream or sent another event.
            let _ = task.await.unwrap();
            let mut eof = [0; 1];
            assert!(!matches!(server.read(&mut eof).await, Ok(n) if n > 0));
        })
        .await
        .unwrap();
    }
}
