//! Read-only HTTPS launcher probe. No redirects, credentials or alternate routes.
use crate::net::{Logger, Proxy};
use std::{io, sync::Arc, time::{Duration, Instant}};
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWriteExt}, net::TcpStream, time::timeout};

pub const DEFAULT_URL: &str = "https://www.microsoft.com/";
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ATTEMPTS: usize = 2;
#[derive(Debug, Clone)]
pub struct Failure { pub phase: &'static str, pub detail: String, pub retry: bool }
impl Failure {
    fn new(phase: &'static str, detail: impl Into<String>, retry: bool) -> Self {
        Self { phase, detail: detail.into(), retry }
    }
}
pub fn validate_url(raw: &str) -> Result<reqwest::Url, Failure> {
    let u = reqwest::Url::parse(raw).map_err(|_| Failure::new("CONFIG", "URL invalid", false))?;
    if u.scheme() != "https" || u.host_str().is_none() || u.port_or_known_default() != Some(443)
        || !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some()
    {
        return Err(Failure::new("CONFIG", "HTTPS/443 only; no userinfo, query or fragment", false));
    }
    Ok(u)
}
fn io_failure(phase: &'static str, e: io::Error) -> Failure {
    use io::ErrorKind::*;
    let retry = matches!(e.kind(), TimedOut | ConnectionRefused | ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof | Interrupted);
    Failure::new(phase, format!("{:?}", e.kind()), retry)
}
async fn headers<R: AsyncRead + Unpin>(r: &mut R, phase: &'static str) -> Result<String, Failure> {
    // Do not read bytes beyond CONNECT headers into the subsequent TLS handshake.
    let mut data = Vec::with_capacity(1024);
    for _ in 0..16384 {
        let b = r.read_u8().await.map_err(|e| io_failure(phase, e))?;
        data.push(b);
        if data.ends_with(b"\r\n\r\n") {
            return String::from_utf8(data).map_err(|_| Failure::new(phase, "invalid header encoding", false));
        }
    }
    Err(Failure::new(phase, "header exceeds 16 KiB", false))
}
fn status(h: &str, phase: &'static str) -> Result<u16, Failure> {
    let mut parts = h.lines().next().unwrap_or("").split_whitespace();
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(Failure::new(phase, "invalid HTTP status line", false));
    }
    parts.next().and_then(|s| s.parse::<u16>().ok()).filter(|c| (100..=599).contains(c))
        .ok_or_else(|| Failure::new(phase, "invalid HTTP status", false))
}
fn connect_status(h: &str) -> Result<(), Failure> {
    let code = status(h, "CONNECT")?;
    if code == 200 { return Ok(()); }
    let phase = h.lines().skip(1).find_map(|l| {
        let (k,v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("x-ns-connect-phase") { Some(v.trim()) } else { None }
    });
    let (p, retry) = match (code, phase) {
        (403 | 407, _) | (_, Some("POLICY")) => ("POLICY", false),
        (_, Some("ADAPTER")) => ("ADAPTER", false),
        (_, Some("DNS")) => ("DNS", false),
        (_, Some("UPSTREAM_TIMEOUT")) => ("UPSTREAM_TIMEOUT", true),
        (_, Some("TCP")) => ("TCP", false),
        (502 | 503 | 504, _) => ("CONNECT", true),
        _ => ("CONNECT", false),
    };
    Err(Failure::new(p, format!("CONNECT HTTP {code}"), retry))
}
fn log_stage(log: &Logger, label: &str, attempt: usize, phase: &str, started: Instant) {
    log.log(&format!("[{label}] SELFTEST attempt={attempt} phase={phase} OK elapsed_ms={}", started.elapsed().as_millis()));
}
// Conservative check: do not override a configured proxy/PAC or unresolved auto-detection.
#[repr(C)]
struct IeProxy { auto_detect: i32, auto_url: *mut u16, proxy: *mut u16, bypass: *mut u16 }
#[repr(C)]
struct DefaultProxy { access: u32, proxy: *mut u16, bypass: *mut u16 }
#[link(name="winhttp")]
extern "system" {
    fn WinHttpGetIEProxyConfigForCurrentUser(cfg: *mut IeProxy) -> i32;
    fn WinHttpGetDefaultProxyConfiguration(cfg: *mut DefaultProxy) -> i32;
}
#[link(name="kernel32")]
extern "system" { fn GlobalFree(h: *mut std::ffi::c_void) -> *mut std::ffi::c_void; }
pub fn policy(chrome: bool) -> Result<(), Failure> {
    let deny = || Failure::new("POLICY", "system/managed proxy or PAC configured or not verifiable", false);
    unsafe {
        let mut ie: IeProxy = std::mem::zeroed();
        let ok = WinHttpGetIEProxyConfigForCurrentUser(&mut ie) != 0;
        let configured = ie.auto_detect != 0 || !ie.auto_url.is_null() || !ie.proxy.is_null();
        for p in [ie.auto_url, ie.proxy, ie.bypass] { if !p.is_null() { GlobalFree(p.cast()); } }
        if !ok || configured { return Err(deny()); }
        let mut sys: DefaultProxy = std::mem::zeroed();
        let ok = WinHttpGetDefaultProxyConfiguration(&mut sys) != 0;
        let configured = sys.access != 1 || !sys.proxy.is_null();
        for p in [sys.proxy, sys.bypass] { if !p.is_null() { GlobalFree(p.cast()); } }
        if !ok || configured { return Err(deny()); }
    }
    if ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) { return Err(deny()); }
    if chrome {
        use winreg::{RegKey, enums::{HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY}};
        for hive in [HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
                match RegKey::predef(hive).open_subkey_with_flags(r"Software\Policies\Google\Chrome", KEY_READ | view) {
                    Ok(key) => {
                        for name in ["ProxyMode","ProxyServer","ProxyPacUrl","ProxyBypassList","ProxySettings"] {
                            match key.get_raw_value(name) {
                                Ok(_) => return Err(deny()),
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                                Err(_) => return Err(deny()),
                            }
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                    Err(_) => return Err(deny()),
                }
            }
        }
    }
    Ok(())
}
async fn once(p: &Proxy, u: &reqwest::Url, log: &Logger, label: &str, attempt: usize) -> Result<u16, Failure> {
    let host = u.host_str().unwrap();
    let authority = format!("{host}:443");
    let mut phase = "ADAPTER";
    let whole = Instant::now();
    let result = timeout(ATTEMPT_TIMEOUT, async {
        p.validate().map_err(|e| Failure::new("ADAPTER_OR_LISTENER", e.to_string(), false))?;
        log_stage(log,label,attempt,phase,whole);
        phase = "LOCAL_TCP";
        let t = Instant::now();
        let mut s = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST,p.port)).await.map_err(|e|io_failure(phase,e))?;
        log_stage(log,label,attempt,phase,t);
        phase = "CONNECT";
        let t = Instant::now();
        s.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes()).await.map_err(|e|io_failure(phase,e))?;
        let h = headers(&mut s,phase).await?;
        connect_status(&h)?;
        log_stage(log,label,attempt,phase,t);
        phase = "TLS";
        let t = Instant::now();
        let tls = native_tls::TlsConnector::new().map_err(|_|Failure::new("TLS","TLS configuration failed",false))?;
        let mut s = tokio_native_tls::TlsConnector::from(tls).connect(host,s).await
            .map_err(|_|Failure::new("TLS","TLS handshake or certificate verification failed",false))?;
        log_stage(log,label,attempt,phase,t);
        phase = "HTTP";
        let t = Instant::now();
        s.write_all(format!("GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept: */*\r\n\r\n",u.path()).as_bytes()).await.map_err(|e|io_failure(phase,e))?;
        for _ in 0..5 {
            let h = headers(&mut s,phase).await?;
            let code = status(&h,phase)?;
            if code >= 200 {
                log_stage(log,label,attempt,phase,t);
                return Ok(code);
            }
        }
        Err(Failure::new("HTTP","too many informational responses",false))
    }).await;
    match result {
        Ok(r) => r,
        Err(_) => Err(Failure::new(phase,"attempt timeout (15s)",true)),
    }
}
pub async fn run(p: Arc<Proxy>, raw: String, log: Logger, label: String, chrome: bool) -> Result<u16, Failure> {
    let u = validate_url(&raw)?;
    for attempt in 1..=MAX_ATTEMPTS {
        policy(chrome)?;
        let t = Instant::now();
        match once(&p,&u,&log,&label,attempt).await {
            Ok(code) => {
                log.log(&format!("[{label}] SELFTEST attempt={attempt} transport=HTTPS_VERIFIED HTTP={code} elapsed_ms={} business=NOT_TESTED",t.elapsed().as_millis()));
                if matches!(code, 502 | 503 | 504) && attempt < MAX_ATTEMPTS { continue; }
                return Ok(code);
            }
            Err(e) => {
                log.log(&format!("[{label}] SELFTEST attempt={attempt} phase={} error={} elapsed_ms={} retry={}",e.phase,e.detail,t.elapsed().as_millis(),e.retry && attempt < MAX_ATTEMPTS));
                if !e.retry || attempt == MAX_ATTEMPTS { return Err(e); }
            }
        }
    }
    unreachable!()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn config() {
        assert!(validate_url("https://example.com/health").is_ok());
        for bad in ["http://example.com", "https://user:pw@example.com/", "https://example.com/?token=x", "https://example.com:444/", "https://example.com/#x"] {
            assert!(!validate_url(bad).unwrap_err().retry);
        }
    }
    #[test] fn connect_phases() {
        assert!(connect_status("HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert_eq!(connect_status("HTTP/1.1 403 Forbidden\r\n\r\n").unwrap_err().phase,"POLICY");
        assert_eq!(connect_status("HTTP/1.1 502 Bad Gateway\r\nx-ns-connect-phase: DNS\r\n\r\n").unwrap_err().phase,"DNS");
        assert!(connect_status("HTTP/1.1 502 Bad Gateway\r\nx-ns-connect-phase: UPSTREAM_TIMEOUT\r\n\r\n").unwrap_err().retry);
        assert_eq!(status("HTTP/1.1 403 Forbidden\r\n\r\n","HTTP").unwrap(),403);
    }
    #[tokio::test] async fn header_reader_preserves_tunnel() {
        let mut data = &b"HTTP/1.1 200 OK\r\n\r\nTLS"[..];
        assert!(headers(&mut data,"CONNECT").await.is_ok());
        assert_eq!(data,b"TLS");
    }
}
