use crate::model::public_ip;
use hyper::{
    body::HttpBody, server::conn::Http, service::service_fn, Body, Client, Method, Request,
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
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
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
    match e.kind() {
        io::ErrorKind::TimedOut => {
            let detail = e.to_string();
            if matches!(detail.as_str(),"DNS timeout" | "TCP timeout" | "adapter timeout") { detail } else { "TCP timeout".into() }
        },
        io::ErrorKind::ConnectionRefused => "connection refused".into(),
        _ => {
            let t = e.to_string();
            if [
                "adapter unavailable",
                "adapter changed",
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
    identity: Option<(u32, Ipv4Addr)>,
    label: String,
    stats: Arc<Stats>,
    log: Logger,
}
impl Dial {
    async fn connect(&self, uri: Uri, is_connect: bool) -> io::Result<TcpStream> {
        self.stats.attempts.fetch_add(1, Relaxed);
        let started = std::time::Instant::now();
        let r = self.inner(uri, is_connect).await;
        match &r {
            Ok(s) => {
                self.stats.ok.fetch_add(1, Relaxed);
                self.log.log(&format!(
                    "[{}] upstream TCP OK; local={:?}",
                    self.label,
                    s.local_addr().ok()
                ));
            }
            Err(e) => {
                self.stats.failed.fetch_add(1, Relaxed);
                self.log.log(&format!(
                    "[{}] upstream FAILED ({}); elapsed_ms={}; no fallback",
                    self.label,
                    error_kind(e),
                    started.elapsed().as_millis()
                ));
            }
        }
        r
    }
    async fn inner(&self, uri: Uri, is_connect: bool) -> io::Result<TcpStream> {
        let (host, port) = destination(&uri, is_connect)?;
        let name = self.adapter.clone();
        let identity = self.identity;
        let log = self.log.clone();
        let label = self.label.clone();
        let mut timeout_phase = "adapter timeout";
        let r = timeout(Duration::from_secs(12), async {
            let started = std::time::Instant::now();
            let a = wifi_by_name(&name)?;
            if identity != Some((a.index, a.ip)) { return Err(err("adapter changed")); }
            log.log(&format!("[{label}] adapter OK elapsed_ms={}", started.elapsed().as_millis()));
            timeout_phase = "DNS timeout";
            let dns_start = std::time::Instant::now();
            let ips = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| err("DNS lookup failed"))?;
            let ips = dns_candidates(ips)?;
            log.log(&format!("[{label}] DNS OK elapsed_ms={}", dns_start.elapsed().as_millis()));
            timeout_phase = "TCP timeout";
            let tcp_start = std::time::Instant::now();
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
            log.log(&format!("[{label}] TCP OK elapsed_ms={}", tcp_start.elapsed().as_millis()));
            TcpStream::from_std(t)
        })
        .await;
        r.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, timeout_phase))?
    }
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
async fn handle<C>(
    mut r: Request<Body>,
    d: Dial,
    client: Client<C, Body>,
    stop: watch::Receiver<bool>,
) -> Result<Response<Body>, std::convert::Infallible>
where
    C: hyper::client::connect::Connect + Clone + Send + Sync + 'static,
{
    d.stats.requests.fetch_add(1, Relaxed);
    // Re-evaluate known system proxy/PAC configuration on each new request, not by polling.
    if let Err(e) = crate::probe::policy(false) {
        d.log.log(&format!("[{}] request blocked by proxy policy: {}",d.label,e.detail));
        return Ok(response(StatusCode::FORBIDDEN,"Proxy policy not verified"));
    }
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
                let kind = error_kind(&e);
                let phase = match kind.as_str() {
                    "adapter unavailable" | "adapter changed" | "interface binding error" | "interface local IP mismatch" => "ADAPTER",
                    "DNS lookup failed" | "DNS returned no addresses" => "DNS",
                    "DNS returned loopback only" | "DNS returned no IPv4 addresses" | "no allowed public IPv4 address" | "port not supported" => "POLICY",
                    "DNS timeout" => "DNS_TIMEOUT",
                    "TCP timeout" => "TCP_TIMEOUT",
                    "adapter timeout" => "ADAPTER",
                    _ => "TCP",
                };
                let mut resp = response(StatusCode::BAD_GATEWAY, "Wi-Fi proxy upstream failed");
                resp.headers_mut().insert("x-ns-connect-phase", hyper::header::HeaderValue::from_static(phase));
                return Ok(resp);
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
    let result = timeout(Duration::from_secs(20), client.request(r)).await;
    let mut resp = match result {
        Ok(Ok(v)) => v,
        _ => {
            return Ok(response(
                StatusCode::BAD_GATEWAY,
                "Wi-Fi proxy upstream failed",
            ))
        }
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
    alive: Arc<AtomicBool>,
    adapter: String,
    identity: Option<(u32, Ipv4Addr)>,
    label: String,
    log: Logger,
}
impl Proxy {
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    pub fn validate(&self) -> io::Result<()> {
        if !self.alive.load(Relaxed) || *self.stop.borrow() { return Err(err("proxy listener stopped")); }
        let a = wifi_by_name(&self.adapter)?;
        if self.identity != Some((a.index, a.ip)) { return Err(err("adapter changed")); }
        Ok(())
    }
    pub fn close(&self) {
        self.alive.store(false, Relaxed);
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
    shared: bool,
) -> io::Result<Arc<Proxy>> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let stats = Arc::new(Stats::default());
    let (stop, rx) = watch::channel(false);
    let alive = Arc::new(AtomicBool::new(true));
    let identity = wifi_by_name(&adapter).ok().map(|a| (a.index, a.ip));
    let p = Arc::new(Proxy {
        port,
        stats: stats.clone(),
        stop,
        alive: alive.clone(),
        adapter: adapter.clone(),
        identity,
        label: label.clone(),
        log: log.clone(),
    });
    let dial = Dial {
        adapter,
        identity,
        label,
        stats,
        log,
    };
    rt.spawn(async move{let listener=match TcpListener::from_std(listener){Ok(v)=>v,Err(_)=>{alive.store(false, Relaxed);return}};let dc=dial.clone();let connector=tower::service_fn(move|uri:Uri|{let dc=dc.clone();Box::pin(async move{dc.connect(uri,false).await})});let client=Client::builder().pool_max_idle_per_host(if shared{0}else{8}).pool_idle_timeout(Duration::from_secs(45)).build::<_,Body>(connector);loop{tokio::select!{_ = closed(rx.clone())=>break,res=listener.accept()=>{let (s,_)=match res{Ok(v)=>v,Err(_)=>break};let d=dial.clone();let c=client.clone();let stop=rx.clone();tokio::spawn(async move{let st=stop.clone();let svc=service_fn(move|r|handle(r,d.clone(),c.clone(),st.clone()));let mut http=Http::new();http.http1_only(true).http1_header_read_timeout(Duration::from_secs(10));tokio::select!{_ = closed(stop)=>{},_=http.serve_connection(s,svc).with_upgrades()=>{}}});}}}alive.store(false, Relaxed);});
    Ok(p)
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

#[cfg(test)]
mod listener_regression {
    use super::*;
    #[test]
    fn shared_listener_is_reused_and_closed_state_is_detected() {
        let rt=runtime().unwrap();
        let log=Logger(Arc::new(Mutex::new(std::env::temp_dir().join("ns-v115-shared-test.log"))));
        let mut r=crate::model::SharedRegistry::<u32,Proxy>::default();
        let a=r.acquire(1,||start_shared(&rt,"none".into(),log.clone())).unwrap();
        let b=r.acquire(1,||start_shared(&rt,"none".into(),log.clone())).unwrap();
        assert!(Arc::ptr_eq(&a,&b));
        assert_eq!(a.port,b.port);
        a.close();
        assert_eq!(b.validate().unwrap_err().to_string(),"proxy listener stopped");
    }
}
