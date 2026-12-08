use crate::{model::public_ip,universal_route::{self,Kind,Route}};
use hyper::{
    body::HttpBody, server::conn::Http, service::service_fn, Body, Method, Request,
    Response, StatusCode, Uri,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    fs::OpenOptions,
    io,
    io::Write,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::windows::io::AsRawSocket,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::Runtime,
    sync::watch,
    time::timeout,
};
#[derive(Clone, Debug)]
pub struct Adapter {
    pub index: u32,
    pub name: String,
    pub ip: Ipv4Addr,
    pub kind: u32,
}
#[repr(C)]
struct SocketAddress {
    ptr: *const u8,
    len: i32,
}
#[repr(C)]
struct Unicast {
    length: u32,
    flags: u32,
    next: *const Unicast,
    address: SocketAddress,
}
#[repr(C)]
struct Head {
    length: u32,
    index: u32,
    next: *const Head,
    adapter_name: usize,
    first_unicast: *const Unicast,
    anycast: usize,
    multicast: usize,
    dns: usize,
    suffix: usize,
    description: usize,
    friendly: *const u16,
    physical: [u8; 8],
    physical_len: u32,
    flags: u32,
    mtu: u32,
    kind: u32,
    oper: u32,
}
#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: usize,
        buffer: *mut Head,
        size: *mut u32,
    ) -> u32;
}
#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, opt: i32, val: *const u8, len: i32) -> i32;
    fn getsockopt(s: usize, level: i32, opt: i32, val: *mut u8, len: *mut i32) -> i32;
    fn WSAGetLastError() -> i32;
}
pub fn adapters() -> Vec<Adapter> {
    unsafe {
        let mut size = 15000u32;
        for _ in 0..3 {
            if size == 0 || size > 4 * 1024 * 1024 {
                return vec![];
            }
            let mut buf = vec![0u64; (size as usize).div_ceil(8)];
            let r = GetAdaptersAddresses(2, 0, 0, buf.as_mut_ptr().cast(), &mut size);
            if r == 111 {
                continue;
            }
            if r != 0 {
                return vec![];
            }
            let mut out = vec![];
            let mut p = buf.as_ptr().cast::<Head>();
            while !p.is_null() {
                let h = &*p;
                if h.length >= 112 && h.oper == 1 && !h.friendly.is_null() {
                    let mut n = 0;
                    while *h.friendly.add(n) != 0 {
                        n += 1
                    }
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(h.friendly, n));
                    let mut u = h.first_unicast;
                    while !u.is_null() {
                        let a = &(*u).address;
                        if a.len >= 16
                            && !a.ptr.is_null()
                            && u16::from_ne_bytes([*a.ptr, *a.ptr.add(1)]) == 2
                        {
                            let ip = Ipv4Addr::new(
                                *a.ptr.add(4),
                                *a.ptr.add(5),
                                *a.ptr.add(6),
                                *a.ptr.add(7),
                            );
                            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                                out.push(Adapter {
                                    index: h.index,
                                    name: name.clone(),
                                    ip,
                                    kind: h.kind,
                                });
                            }
                        }
                        u = (*u).next;
                    }
                }
                p = h.next;
            }
            return out;
        }
        vec![]
    }
}
fn err(s: &str) -> io::Error {
    io::Error::other(s.to_owned())
}
pub fn wifi() -> io::Result<Adapter> {
    wifi_from(&adapters())
}
pub fn wifi_from(adapters: &[Adapter]) -> io::Result<Adapter> {
    let mut wifi = adapters.iter().filter(|a| a.kind == 71);
    if let Some(a) = wifi.clone().find(|a| a.name.eq_ignore_ascii_case("Wi-Fi")) {
        return Ok(a.clone());
    }
    match (wifi.next(), wifi.next()) {
        (Some(a), None) => Ok(a.clone()),
        _ => Err(err("adapter unavailable")),
    }
}
// A single shared runtime, created only when a proxy is requested. No system-wide priority changes.
pub fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_keep_alive(Duration::from_secs(10))
        .enable_all()
        .build()
}
fn wifi_by_name(name: &str) -> io::Result<Adapter> {
    adapters()
        .into_iter()
        .find(|a| a.kind == 71 && a.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| err("adapter unavailable"))
}
fn bound(a: &Adapter, dst: SocketAddrV4, limit: Duration) -> io::Result<std::net::TcpStream> {
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    unsafe {
        let index = a.index.to_be();
        let sock = s.as_raw_socket() as usize;
        if setsockopt(sock, 0, 31, (&index as *const u32).cast(), 4) != 0 {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        let mut actual = 0u32;
        let mut size = 4;
        if getsockopt(sock, 0, 31, (&mut actual as *mut u32).cast(), &mut size) != 0
            || actual != a.index
            || size != 4
        {
            return Err(err("interface binding error"));
        }
    }
    s.bind(&SocketAddrV4::new(a.ip, 0).into())?;
    s.connect_timeout(&dst.into(), limit)?;
    let t: std::net::TcpStream = s.into();
    if t.local_addr()?.ip() != std::net::IpAddr::V4(a.ip) {
        return Err(err("interface local IP mismatch"));
    }
    t.set_nonblocking(true)?;
    Ok(t)
}
fn destination(uri: &Uri, connect: bool) -> io::Result<(String, u16)> {
    let auth = uri.authority().ok_or_else(|| err("invalid destination"))?;
    let host = auth.host();
    let port = match auth.port_u16() {
        Some(p) => p,
        None if !connect => 80,
        None => return Err(err("port not supported")),
    };
    if host.is_empty() || auth.as_str().contains('@') || !matches!(port, 80 | 443) {
        return Err(err("port not supported"));
    }
    Ok((host.to_owned(), port))
}
// Preserve the existing public IPv4 policy. Distinguish DNS observations
// without attempting a different resolver, route, address or network policy.
fn dns_candidates(ips: impl IntoIterator<Item = SocketAddr>) -> io::Result<Vec<SocketAddrV4>> {
    let mut allowed = Vec::new();
    let mut total = 0usize;
    let mut ipv4 = 0usize;
    let mut loopback = 0usize;
    for ip in ips {
        total += 1;
        if ip.ip().is_loopback() {
            loopback += 1;
        }
        if let SocketAddr::V4(v) = ip {
            ipv4 += 1;
            if public_ip(*v.ip()) {
                allowed.push(v);
            }
        }
    }
    if !allowed.is_empty() {
        return Ok(allowed);
    }
    if total == 0 {
        return Err(err("DNS returned no addresses"));
    }
    if loopback == total {
        return Err(err("DNS returned loopback only"));
    }
    if ipv4 == 0 {
        return Err(err("DNS returned no IPv4 addresses"));
    }
    Err(err("no allowed public IPv4 address"))
}
fn error_kind(e: &io::Error) -> String {
    if e.to_string().starts_with("CLOUD_ROUTE_") || e.to_string().starts_with("ROUTE_") || e.to_string().starts_with("UPSTREAM_PROXY_"){return e.to_string();}
    match e.kind() {
        io::ErrorKind::TimedOut => "timeout".into(),
        io::ErrorKind::ConnectionRefused => "connection refused".into(),
        _ => {
            let t = e.to_string();
            if [
                "adapter unavailable",
                "port not supported",
                "DNS lookup failed",
                "DNS returned no addresses",
                "DNS returned loopback only",
                "DNS returned no IPv4 addresses",
                "connection worker failed",
                "no allowed public IPv4 address",
                "interface binding error",
                "interface local IP mismatch",
                "invalid destination",
            ]
            .contains(&t.as_str())
            {
                t
            } else {
                format!("connection error ({:?})", e.kind())
            }
        }
    }
}
#[derive(Clone)]
pub struct Logger(pub Arc<Mutex<PathBuf>>);
impl Logger {
    pub fn log(&self, s: &str) {
        if let Ok(p) = self.0.lock() {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&*p) {
                let stamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let _ = writeln!(f, "{stamp} {s}");
            }
        }
    }
}
#[derive(Default)]
pub struct Stats {
    pub attempts: AtomicU64,
    pub ok: AtomicU64,
    pub failed: AtomicU64,
    pub requests: AtomicU64,
    pub active: AtomicU64,
    pub responses: AtomicU64,
}
#[derive(Clone)]
struct Dial {
    adapter: String,
    label: String,
    stats: Arc<Stats>,
    log: Logger,
}
trait Tunnel:AsyncRead+AsyncWrite+Unpin+Send{}
impl<T:AsyncRead+AsyncWrite+Unpin+Send>Tunnel for T{}
type Stream=Box<dyn Tunnel>;
impl Dial{
    async fn route(&self,uri:&Uri,is_connect:bool)->io::Result<Route>{
        let (host,port)=destination(uri,is_connect)?;
        let scheme=if is_connect{"https"}else{"http"};
        let url=if is_connect{format!("https://{}:{port}/",uri.authority().unwrap().host())}else{uri.to_string()};
        universal_route::for_request(url,scheme.into(),host).await
    }
    async fn connect(&self,uri:Uri,is_connect:bool)->io::Result<Stream>{
        self.stats.attempts.fetch_add(1,Relaxed);
        let result=self.connect_inner(&uri,is_connect).await;
        match &result{
            Ok(_)=>{self.stats.ok.fetch_add(1,Relaxed);self.log.log(&format!("[{}] upstream transport OK; application TLS/business NOT_TESTED",self.label));}
            Err(e)=>{self.stats.failed.fetch_add(1,Relaxed);self.log.log(&format!("[{}] upstream FAILED ({}); no fallback",self.label,error_kind(e)));}
        }
        result
    }
    async fn connect_inner(&self,uri:&Uri,is_connect:bool)->io::Result<Stream>{
        let (host,port)=destination(uri,is_connect)?;
        let route=self.route(uri,is_connect).await?;
        self.open_route(uri,is_connect,host,port,route).await
    }
    async fn open_route(&self,uri:&Uri,is_connect:bool,host:String,port:u16,route:Route)->io::Result<Stream>{
        match route{
            Route::Direct=>{
                self.log.log(&format!("[{}] route=WINDOWS_DIRECT; selected Wi-Fi",self.label));
                Ok(Box::new(self.direct(host,port).await?))
            }
            Route::Proxy{kind,host:proxy_host,port:proxy_port}=>{
                self.log.log(&format!("[{}] route=WINDOWS_REQUIRED_{kind:?}; selected Wi-Fi",self.label));
                let stream=timeout(Duration::from_secs(12),connect_policy_proxy(&self.adapter,&proxy_host,proxy_port)).await.map_err(|_|err("UPSTREAM_PROXY_TCP_TIMEOUT"))??;
                let mut stream:Stream=if kind==Kind::Https{
                    let connector=native_tls::TlsConnector::new().map_err(|_|err("UPSTREAM_PROXY_TLS_INIT_FAILED"))?;
                    let connector=tokio_native_tls::TlsConnector::from(connector);
                    let tls=timeout(Duration::from_secs(15),connector.connect(&proxy_host,stream)).await.map_err(|_|err("UPSTREAM_PROXY_TLS_TIMEOUT"))?.map_err(|_|err("UPSTREAM_PROXY_TLS_VERIFY_FAILED"))?;
                    Box::new(tls)
                }else{Box::new(stream)};
                match kind{
                    Kind::Http|Kind::Https=>{
                        if is_connect{
                            let authority=uri.authority().ok_or_else(||err("invalid destination"))?.as_str();
                            timeout(Duration::from_secs(15),open_proxy_tunnel(&mut stream,authority)).await.map_err(|_|err("UPSTREAM_PROXY_CONNECT_TIMEOUT"))??;
                        }
                    }
                    Kind::Socks4|Kind::Socks4a|Kind::Socks5=>{
                        // Preserve destination public-IP policy. No alternative DNS resolver.
                        let ips=timeout(Duration::from_secs(12),tokio::net::lookup_host((host.as_str(),port))).await.map_err(|_|err("UPSTREAM_PROXY_DNS_TIMEOUT"))?.map_err(|_|err("DNS lookup failed"))?;
                        let ip=*dns_candidates(ips)?[0].ip();
                        timeout(Duration::from_secs(15),open_socks_tunnel(&mut stream,kind,&host,ip,port)).await.map_err(|_|err("UPSTREAM_PROXY_CONNECT_TIMEOUT"))??;
                    }
                }
                Ok(stream)
            }
        }
    }
    async fn direct(&self,host:String,port:u16)->io::Result<TcpStream>{
        let name=self.adapter.clone();
        let r = timeout(Duration::from_secs(12), async move {
            let a = wifi_by_name(&name)?;
            let ips = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| err("DNS lookup failed"))?;
            let ips = dns_candidates(ips)?;
            let t = tokio::task::spawn_blocking(move || {
                let start = std::time::Instant::now();
                let mut last = err("no allowed public IPv4 address");
                for ip in ips {
                    let remain = Duration::from_secs(12).saturating_sub(start.elapsed());
                    if remain.is_zero() {
                        break;
                    }
                    match bound(&a, ip, remain) {
                        Ok(v) => return Ok(v),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            })
            .await
            .map_err(|_| err("connection worker failed"))??;
            TcpStream::from_std(t)
        })
        .await;
        r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timeout"))?
    }
}
// Only the explicit Windows-selected upstream may be a private corporate proxy.
// Direct destinations continue to use dns_candidates/public_ip unchanged.
async fn connect_policy_proxy(adapter:&str,host:&str,port:u16)->io::Result<TcpStream>{
    let a=wifi_by_name(adapter)?;
    let ips=tokio::net::lookup_host((host,port)).await.map_err(|_|err("UPSTREAM_PROXY_DNS_FAILED"))?;
    let ips:Vec<_>=ips.filter_map(|addr|match addr{
        SocketAddr::V4(v) if !v.ip().is_loopback()&&!v.ip().is_unspecified()&&!v.ip().is_multicast()&&!v.ip().is_link_local()&&!v.ip().is_broadcast()&&*v.ip()!=a.ip=>Some(v),
        _=>None,
    }).collect();
    if ips.is_empty(){return Err(err("UPSTREAM_PROXY_NO_ALLOWED_ADDRESS"));}
    let stream=tokio::task::spawn_blocking(move||{
        let start=std::time::Instant::now();
        let mut last=err("UPSTREAM_PROXY_TCP_FAILED");
        for ip in ips{
            let remain=Duration::from_secs(12).saturating_sub(start.elapsed());
            if remain.is_zero(){break;}
            match bound(&a,ip,remain){Ok(s)=>return Ok(s),Err(e)=>last=e}
        }
        Err(last)
    }).await.map_err(|_|err("UPSTREAM_PROXY_WORKER_FAILED"))?.map_err(|e|io::Error::new(e.kind(),format!("UPSTREAM_PROXY_TCP_FAILED ({:?})",e.kind())))?;
    TcpStream::from_std(stream)
}
// Read exactly through the HTTP header terminator, leaving all subsequent
// tunnel bytes untouched. No TLS interception, payload inspection or auth.
async fn read_head<S:AsyncRead+Unpin>(s:&mut S)->io::Result<Vec<u8>>{
    let mut head=Vec::with_capacity(512);
    for _ in 0..16384{
        head.push(s.read_u8().await?);
        if head.ends_with(b"\r\n\r\n"){return Ok(head);}
    }
    Err(err("UPSTREAM_PROXY_HEADERS_TOO_LARGE"))
}
fn status_code(head:&[u8])->io::Result<u16>{
    let first=head.split(|b|*b==b'\n').next().unwrap_or_default();
    let line=std::str::from_utf8(first).map_err(|_|err("UPSTREAM_PROXY_BAD_RESPONSE"))?;
    let mut parts=line.split_ascii_whitespace();
    if !matches!(parts.next(),Some("HTTP/1.0"|"HTTP/1.1")){return Err(err("UPSTREAM_PROXY_BAD_RESPONSE"));}
    let code=parts.next().filter(|s|s.len()==3).and_then(|s|s.parse::<u16>().ok()).filter(|n|(100..=599).contains(n)).ok_or_else(||err("UPSTREAM_PROXY_BAD_RESPONSE"))?;
    Ok(code)
}
async fn open_proxy_tunnel<S:AsyncRead+AsyncWrite+Unpin>(s:&mut S,authority:&str)->io::Result<()>{
    // Only call for the validated Cloud Run authority from Hyper.
    let request=format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    s.write_all(request.as_bytes()).await.map_err(|_|err("UPSTREAM_PROXY_CONNECT_WRITE_FAILED"))?;
    let head=read_head(s).await.map_err(|_|err("UPSTREAM_PROXY_CONNECT_READ_FAILED"))?;
    let code=status_code(&head)?;
    match code{
        200..=299=>Ok(()),
        403=>Err(io::Error::new(io::ErrorKind::PermissionDenied,"UPSTREAM_PROXY_DENIED_HTTP_403")),
        407=>Err(io::Error::new(io::ErrorKind::PermissionDenied,"UPSTREAM_PROXY_AUTH_REQUIRED_HTTP_407")),
        _=>Err(err(&format!("UPSTREAM_PROXY_CONNECT_HTTP_{code}"))),
    }
}

// SOCKS protocol negotiation. Only an explicitly Windows-selected upstream is used.
// Authentication-required is fail-closed until dedicated credential handling is integrated.
async fn open_socks_tunnel<S:AsyncRead+AsyncWrite+Unpin>(s:&mut S,kind:Kind,host:&str,ip:Ipv4Addr,port:u16)->io::Result<()>{
    let mut req=Vec::with_capacity(272);
    match kind{
        Kind::Socks4|Kind::Socks4a=>{
            req.extend_from_slice(&[4,1]);
            req.extend_from_slice(&port.to_be_bytes());
            req.extend_from_slice(&if kind==Kind::Socks4a{[0,0,0,1]}else{ip.octets()});
            req.push(0);
            if kind==Kind::Socks4a{
                if host.is_empty()||host.len()>253||host.as_bytes().contains(&0){return Err(err("UPSTREAM_PROXY_SOCKS_HOST_INVALID"))}
                req.extend_from_slice(host.as_bytes());req.push(0);
            }
            s.write_all(&req).await?;
            let mut response=[0u8;8];s.read_exact(&mut response).await?;
            if response[0]!=0||response[1]!=90{return Err(io::Error::new(io::ErrorKind::PermissionDenied,format!("UPSTREAM_PROXY_SOCKS4_REJECTED_{}",response[1])))}
        }
        Kind::Socks5=>{
            s.write_all(&[5,1,0]).await?;
            let mut method=[0u8;2];s.read_exact(&mut method).await?;
            if method!=[5,0]{return Err(io::Error::new(io::ErrorKind::PermissionDenied,"UPSTREAM_PROXY_SOCKS_AUTH_REQUIRED_OR_UNSUPPORTED"))}
            req.extend_from_slice(&[5,1,0,1]);req.extend_from_slice(&ip.octets());req.extend_from_slice(&port.to_be_bytes());
            s.write_all(&req).await?;
            let mut header=[0u8;4];s.read_exact(&mut header).await?;
            if header[0]!=5||header[2]!=0||header[1]!=0{return Err(io::Error::new(io::ErrorKind::PermissionDenied,format!("UPSTREAM_PROXY_SOCKS5_REJECTED_{}",header[1])))}
            let length=match header[3]{1=>4,4=>16,3=>s.read_u8().await? as usize,_=>return Err(err("UPSTREAM_PROXY_SOCKS_BAD_RESPONSE"))};
            let mut tail=vec![0u8;length+2];s.read_exact(&mut tail).await?;
        }
        _=>return Err(err("UPSTREAM_PROXY_SOCKS_PROTOCOL_INVALID")),
    }
    Ok(())
}

const READY_PATH:&str="/__network_switch_1291_ready";
const READY_HEADER:&str="x-network-switch-ready";
fn local_ready_request(r:&Request<Body>)->bool{
    r.method()==Method::GET && r.uri().scheme().is_none() && r.uri().authority().is_none() && r.uri().path_and_query().is_some_and(|p|p.as_str()==READY_PATH)
}

fn strip(h: &mut hyper::HeaderMap) {
    let names: Vec<_> = h
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|s| hyper::header::HeaderName::from_bytes(s.trim().as_bytes()).ok())
        .collect();
    for n in names {
        h.remove(n);
    }
    for n in [
        "connection",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "keep-alive",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        h.remove(n);
    }
}
fn response(code: StatusCode, s: &str) -> Response<Body> {
    Response::builder()
        .status(code)
        .body(Body::from(s.to_owned()))
        .unwrap()
}
struct Active(Arc<Stats>);
impl Active {
    fn new(s: Arc<Stats>) -> Self {
        s.active.fetch_add(1, Relaxed);
        Self(s)
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}
async fn closed(mut r: watch::Receiver<bool>) {
    if *r.borrow() {
        return;
    }
    while r.changed().await.is_ok() {
        if *r.borrow() {
            return;
        }
    }
}

async fn forward_http(d:&Dial,mut r:Request<Body>,stop:watch::Receiver<bool>)->io::Result<Response<Body>>{
    let uri=r.uri().clone();
    let (host,port)=destination(&uri,false)?;
    let route=d.route(&uri,false).await?;
    let absolute=matches!(route,Route::Proxy{kind:Kind::Http|Kind::Https,..});
    d.stats.attempts.fetch_add(1,Relaxed);
    let stream=match d.open_route(&uri,false,host,port,route).await{
        Ok(s)=>{d.stats.ok.fetch_add(1,Relaxed);s}
        Err(e)=>{d.stats.failed.fetch_add(1,Relaxed);return Err(e)}
    };
    if !absolute{
        *r.uri_mut()=uri.path_and_query().map(|p|p.as_str()).unwrap_or("/").parse().map_err(|_|err("invalid destination"))?;
    }
    let (mut sender,conn)=hyper::client::conn::handshake(stream).await.map_err(|_|err("UPSTREAM_PROXY_HTTP_HANDSHAKE_FAILED"))?;
    tokio::spawn(async move{tokio::select!{_=closed(stop)=>{},_=conn=>{}}});
    let resp=sender.send_request(r).await.map_err(|_|err("UPSTREAM_PROXY_HTTP_REQUEST_FAILED"))?;
    if absolute&&resp.status()==StatusCode::PROXY_AUTHENTICATION_REQUIRED{
        return Err(io::Error::new(io::ErrorKind::PermissionDenied,"UPSTREAM_PROXY_AUTH_REQUIRED_HTTP_407"))
    }
    Ok(resp)
}

async fn handle(
    mut r: Request<Body>,
    d: Dial,
    stop: watch::Receiver<bool>,
) -> Result<Response<Body>, std::convert::Infallible> {
    if local_ready_request(&r){
        return Ok(Response::builder().status(StatusCode::NO_CONTENT).header(READY_HEADER,"1").body(Body::empty()).unwrap());
    }
    d.stats.requests.fetch_add(1, Relaxed);
    let active = Active::new(d.stats.clone());
    if r.method() == Method::CONNECT {
        if destination(r.uri(), true).is_err() {
            d.stats.attempts.fetch_add(1, Relaxed);
            d.stats.failed.fetch_add(1, Relaxed);
            d.log.log(&format!(
                "[{}] rejected CONNECT: port not supported",
                d.label
            ));
            return Ok(response(StatusCode::FORBIDDEN, "Unsupported destination"));
        }
        let mut up = match d.connect(r.uri().clone(), true).await {
            Ok(v) => v,
            Err(e) => {
                // Report a real policy refusal, not a synthetic successful tunnel.
                let detail=error_kind(&e);
                let status=if e.kind()==io::ErrorKind::PermissionDenied && !detail.contains("AUTH_REQUIRED"){StatusCode::FORBIDDEN}else{StatusCode::BAD_GATEWAY};
                let body=if detail.starts_with("CLOUD_ROUTE_")||detail.starts_with("ROUTE_")||detail.starts_with("UPSTREAM_PROXY_"){detail.as_str()}else{"Wi-Fi proxy upstream failed"};
                return Ok(response(status,body));
            }
        };
        tokio::spawn(async move {
            let _active = active;
            tokio::select! {_ = closed(stop)=>{}, _=async{if let Ok(mut c)=hyper::upgrade::on(&mut r).await{let _=tokio::io::copy_bidirectional(&mut c,&mut up).await;}}=>{}}
        });
        return Ok(response(StatusCode::OK, ""));
    }
    if r.uri().scheme_str() != Some("http") || destination(r.uri(), false).is_err() {
        return Ok(response(
            StatusCode::BAD_REQUEST,
            "HTTP proxy requests only",
        ));
    }
    let host = r.uri().authority().unwrap().as_str().to_owned();
    strip(r.headers_mut());
    if let Ok(v) = hyper::header::HeaderValue::from_str(&host) {
        r.headers_mut().insert(hyper::header::HOST, v);
    }
    let result = timeout(Duration::from_secs(60), forward_http(&d,r,stop.clone())).await;
    let mut resp=match result{
        Ok(Ok(v))=>v,
        Ok(Err(e))=>{
            d.log.log(&format!("[{}] HTTP forwarding FAILED ({})",d.label,error_kind(&e)));
            return Ok(response(if e.kind()==io::ErrorKind::PermissionDenied{StatusCode::FORBIDDEN}else{StatusCode::BAD_GATEWAY},"Wi-Fi proxy upstream failed"))
        }
        Err(_)=>return Ok(response(StatusCode::GATEWAY_TIMEOUT,"Wi-Fi proxy HTTP timeout")),
    };
    strip(resp.headers_mut());
    d.stats.responses.fetch_add(1, Relaxed);
    let (parts, mut source) = resp.into_parts();
    let (mut tx, body) = Body::channel();
    tokio::spawn(async move {
        let _active = active;
        tokio::select! {_ = closed(stop)=>{}, _=async{while let Some(chunk)=source.data().await{match chunk{Ok(b)=>if tx.send_data(b).await.is_err(){break},Err(_)=>{tx.abort();return}}}}=>{}}
    });
    Ok(Response::from_parts(parts, body))
}
pub struct Proxy {
    pub port: u16,
    pub stats: Arc<Stats>,
    stop: watch::Sender<bool>,
    label: String,
    log: Logger,
}
impl Proxy {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    pub fn is_open(&self)->bool{!*self.stop.borrow() && self.stop.receiver_count()>0}
    pub fn close(&self) {
        let _ = self.stop.send(true);
    }
    pub fn report(&self) {
        let s = &self.stats;
        self.log.log(&format!(
            "[{}] port={} attempts={} TCP_OK={} failed={} active={} HTTP_responses={}",
            self.label,
            self.port,
            s.attempts.load(Relaxed),
            s.ok.load(Relaxed),
            s.failed.load(Relaxed),
            s.active.load(Relaxed),
            s.responses.load(Relaxed)
        ));
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.close();
    }
}
pub fn start(
    rt: &Runtime,
    label: String,
    adapter: String,
    port: u16,
    log: Logger,
) -> io::Result<Arc<Proxy>> {
    start_impl(rt, label, adapter, port, log, false)
}
pub fn start_shared(rt: &Runtime, adapter: String, log: Logger) -> io::Result<Arc<Proxy>> {
    start_impl(rt, "Shared Wi-Fi".into(), adapter, 0, log, true)
}
fn start_impl(
    rt: &Runtime,
    label: String,
    adapter: String,
    port: u16,
    log: Logger,
    _shared: bool,
) -> io::Result<Arc<Proxy>> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let stats = Arc::new(Stats::default());
    let (stop, rx) = watch::channel(false);
    let p = Arc::new(Proxy {
        port,
        stats: stats.clone(),
        stop,
        label: label.clone(),
        log: log.clone(),
    });
    let dial = Dial {
        adapter,
        label,
        stats,
        log,
    };
    rt.spawn(async move{let listener=match TcpListener::from_std(listener){Ok(v)=>v,Err(_)=>return};loop{tokio::select!{_ = closed(rx.clone())=>break,res=listener.accept()=>{let (s,_)=match res{Ok(v)=>v,Err(_)=>break};let d=dial.clone();let stop=rx.clone();tokio::spawn(async move{let st=stop.clone();let svc=service_fn(move|r|handle(r,d.clone(),st.clone()));let mut http=Http::new();http.http1_only(true).http1_header_read_timeout(Duration::from_secs(10));tokio::select!{_ = closed(stop)=>{},_=http.serve_connection(s,svc).with_upgrades()=>{}}});}}}});
    Ok(p)
}

// Listener readiness only. A different website must not gate an app launch.
// Real remote policy and TLS are evaluated by the actual tunnel and application.
pub async fn probe(p:&Proxy)->io::Result<u16>{
    if !p.is_open(){return Err(err("proxy listener stopped"));}
    timeout(Duration::from_secs(3),async{
        let mut s=TcpStream::connect((Ipv4Addr::LOCALHOST,p.port)).await?;
        s.write_all(format!("GET {READY_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",p.port).as_bytes()).await?;
        let head=read_head(&mut s).await?;
        let code=status_code(&head)?;
        let text=String::from_utf8_lossy(&head).to_ascii_lowercase();
        if code==204&&text.split("\r\n").any(|l|l.trim()=="x-network-switch-ready: 1"){Ok(code)}else{Err(err("proxy listener readiness response invalid"))}
    }).await.map_err(|_|io::Error::new(io::ErrorKind::TimedOut,"local proxy readiness timeout"))?
}

#[cfg(test)]
mod cloud_compat_tests{
    use super::*;
    #[test]fn listener_only_no_external_request(){
        let rt=runtime().unwrap();
        let l=Logger(Arc::new(Mutex::new(std::env::temp_dir().join("ns-ready-test.log"))));
        let p=start(&rt,"test".into(),"no adapter required for local check".into(),0,l).unwrap();
        assert_eq!(rt.block_on(probe(&p)).unwrap(),204);
        assert_eq!(p.stats.requests.load(Relaxed),0);
        assert_eq!(p.stats.attempts.load(Relaxed),0);
        p.close();assert!(rt.block_on(probe(&p)).is_err());
    }
    #[tokio::test]
    async fn required_proxy_connect_preserves_tunnel_bytes(){
        let (mut c,mut server)=tokio::io::duplex(8192);
        let mock=tokio::spawn(async move{
            let h=read_head(&mut server).await.unwrap();
            let request=String::from_utf8(h).unwrap();
            assert!(request.starts_with(&format!("CONNECT {}:443 HTTP/1.1\r\n","pfd1291-netprobe-78092201115.asia-southeast1.run.app")));
            assert!(!request.to_ascii_lowercase().contains("authorization"));
            server.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
            let mut b=[0;4];server.read_exact(&mut b).await.unwrap();server.write_all(&b).await.unwrap();
        });
        open_proxy_tunnel(&mut c,&format!("{}:443","pfd1291-netprobe-78092201115.asia-southeast1.run.app")).await.unwrap();
        c.write_all(&[22,3,3,0]).await.unwrap();
        let mut b=[0;4];c.read_exact(&mut b).await.unwrap();assert_eq!(b,[22,3,3,0]);
        mock.await.unwrap();
    }
    #[tokio::test]
    async fn upstream_denial_and_auth_never_succeed(){
        for code in [403,407,502]{
            let (mut c,mut server)=tokio::io::duplex(8192);
            let mock=tokio::spawn(async move{
                read_head(&mut server).await.unwrap();
                server.write_all(format!("HTTP/1.1 {code} Rejected\r\n\r\n").as_bytes()).await.unwrap();
            });
            let e=open_proxy_tunnel(&mut c,&format!("{}:443","pfd1291-netprobe-78092201115.asia-southeast1.run.app")).await.unwrap_err();
            assert!(e.to_string().contains(&code.to_string()));
            mock.await.unwrap();
        }
    }
    #[tokio::test]
    async fn socks5_success_and_denial(){
        for accepted in [true,false]{
            let (mut c,mut server)=tokio::io::duplex(1024);
            let mock=tokio::spawn(async move{
                let mut greeting=[0u8;3];server.read_exact(&mut greeting).await.unwrap();assert_eq!(greeting,[5,1,0]);
                server.write_all(&[5,0]).await.unwrap();
                let mut req=[0u8;10];server.read_exact(&mut req).await.unwrap();assert_eq!(req,[5,1,0,1,8,8,8,8,1,187]);
                server.write_all(&[5,if accepted{0}else{2},0,1,0,0,0,0,0,0]).await.unwrap();
            });
            let result=open_socks_tunnel(&mut c,Kind::Socks5,"service.example.com",Ipv4Addr::new(8,8,8,8),443).await;
            assert_eq!(result.is_ok(),accepted);mock.await.unwrap();
        }
    }
    #[tokio::test]
    async fn socks4_and_4a(){
        for kind in [Kind::Socks4,Kind::Socks4a]{
            let (mut c,mut server)=tokio::io::duplex(1024);
            let mock=tokio::spawn(async move{
                let mut head=[0u8;9];server.read_exact(&mut head).await.unwrap();assert_eq!(&head[..4],&[4,1,1,187]);
                if kind==Kind::Socks4a{
                    assert_eq!(&head[4..8],&[0,0,0,1]);
                    let mut h=Vec::new();loop{let b=server.read_u8().await.unwrap();if b==0{break}h.push(b);}
                    assert_eq!(h,b"service.example.com");
                }else{assert_eq!(&head[4..8],&[8,8,8,8]);}
                server.write_all(&[0,90,0,0,0,0,0,0]).await.unwrap();
            });
            open_socks_tunnel(&mut c,kind,"service.example.com",Ipv4Addr::new(8,8,8,8),443).await.unwrap();mock.await.unwrap();
        }
    }
    #[test]fn local_probe_path_only(){
        assert!(local_ready_request(&Request::builder().method(Method::GET).uri(READY_PATH).body(Body::empty()).unwrap()));
        for uri in ["http://example.com/__network_switch_1291_ready","/__network_switch_1291_ready?x=1","/other"]{
            assert!(!local_ready_request(&Request::builder().method(Method::GET).uri(uri).body(Body::empty()).unwrap()));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn port_limits() {
        assert!(destination(&"example.com:443".parse().unwrap(), true).is_ok());
        assert!(destination(&"http://example.com:22/".parse().unwrap(), false).is_err());
    }
    #[test]
    fn wifi_selection() {
        let a = |name: &str, kind: u32, index: u32| Adapter {
            index,
            name: name.into(),
            kind,
            ip: Ipv4Addr::new(192, 0, 2, 1),
        };
        let e = a("Ethernet", 6, 1);
        let w = a("Wireless", 71, 2);
        let w2 = a("Wi-Fi", 71, 3);
        assert!(wifi_from(std::slice::from_ref(&e)).is_err());
        assert_eq!(wifi_from(&[e.clone(), w.clone()]).unwrap().index, 2);
        assert_eq!(wifi_from(&[w.clone(), w2.clone()]).unwrap().index, 3);
        assert!(wifi_from(&[w, a("Other", 71, 4)]).is_err());
    }
    #[test]
    fn reserve() {
        let rt = runtime().unwrap();
        let l = Logger(Arc::new(Mutex::new(
            std::env::temp_dir().join("ns-test.log"),
        )));
        let p = start(&rt, "test".into(), "none".into(), 0, l.clone()).unwrap();
        assert!(start(&rt, "test2".into(), "none".into(), p.port, l).is_err());
    }
}

#[cfg(test)]
mod dns_diagnostic_tests {
    use super::*;
    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }
    #[test]
    fn dns_observations_do_not_change_policy() {
        assert_eq!(
            dns_candidates([]).unwrap_err().to_string(),
            "DNS returned no addresses"
        );
        assert_eq!(
            dns_candidates([addr("127.0.0.1:443"), addr("[::1]:443")])
                .unwrap_err()
                .to_string(),
            "DNS returned loopback only"
        );
        assert_eq!(
            dns_candidates([addr("[2001:db8::1]:443")])
                .unwrap_err()
                .to_string(),
            "DNS returned no IPv4 addresses"
        );
        assert_eq!(
            dns_candidates([addr("192.168.1.1:443"), addr("127.0.0.1:443")])
                .unwrap_err()
                .to_string(),
            "no allowed public IPv4 address"
        );
        assert_eq!(
            dns_candidates([addr("127.0.0.1:443"), addr("8.8.8.8:443")]).unwrap(),
            vec!["8.8.8.8:443".parse::<SocketAddrV4>().unwrap()]
        );
    }
}
