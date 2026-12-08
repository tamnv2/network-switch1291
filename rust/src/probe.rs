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
        (_, Some("DNS_TIMEOUT")) => ("DNS_TIMEOUT", true),
        (_, Some("TCP_TIMEOUT")) => ("TCP_TIMEOUT", true),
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
fn policy_denied(reason: impl Into<String>) -> Failure {
    Failure::new("POLICY", reason, false)
}
// A pointer may be allocated for an empty string. Do not log the URL or proxy address.
unsafe fn nonempty_wide(p: *const u16) -> bool { !p.is_null() && *p != 0 }
fn ie_policy(ok: bool, auto_detect: bool, pac: bool, proxy: bool) -> Result<(), Failure> {
    if !ok { return Err(policy_denied("IE_CONFIG_UNVERIFIED")); }
    if pac { return Err(policy_denied("IE_PAC_CONFIGURED")); }
    if proxy { return Err(policy_denied("IE_PROXY_CONFIGURED")); }
    if auto_detect { return Err(policy_denied("IE_AUTO_DETECT_UNRESOLVED")); }
    Ok(())
}
fn winhttp_policy(ok: bool, access: u32, proxy: bool) -> Result<(), Failure> {
    if !ok { return Err(policy_denied("WINHTTP_CONFIG_UNVERIFIED")); }
    if access != 1 || proxy { return Err(policy_denied("WINHTTP_PROXY_CONFIGURED")); }
    Ok(())
}
pub fn policy(chrome: bool) -> Result<(), Failure> {
    unsafe {
        let mut ie: IeProxy = std::mem::zeroed();
        let ok = WinHttpGetIEProxyConfigForCurrentUser(&mut ie) != 0;
        let result = ie_policy(ok, ie.auto_detect != 0, nonempty_wide(ie.auto_url), nonempty_wide(ie.proxy));
        for p in [ie.auto_url, ie.proxy, ie.bypass] { if !p.is_null() { GlobalFree(p.cast()); } }
        result?;
        let mut sys: DefaultProxy = std::mem::zeroed();
        let ok = WinHttpGetDefaultProxyConfiguration(&mut sys) != 0;
        let result = winhttp_policy(ok, sys.access, nonempty_wide(sys.proxy));
        for p in [sys.proxy, sys.bypass] { if !p.is_null() { GlobalFree(p.cast()); } }
        result?;
    }
    if ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"].iter().any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty())) { return Err(policy_denied("INHERITED_PROXY_ENV")); }
    if chrome {
        use winreg::{RegKey, enums::{HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY}};
        for hive in [HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
                match RegKey::predef(hive).open_subkey_with_flags(r"Software\Policies\Google\Chrome", KEY_READ | view) {
                    Ok(key) => {
                        for name in ["ProxyMode","ProxyServer","ProxyPacUrl","ProxyBypassList","ProxySettings"] {
                            match key.get_raw_value(name) {
                                Ok(_) => return Err(policy_denied(format!("CHROME_MANAGED_{name}"))),
                                Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                                Err(_) => return Err(policy_denied("CHROME_POLICY_UNVERIFIED")),
                            }
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {},
                    Err(_) => return Err(policy_denied("CHROME_POLICY_UNVERIFIED")),
                }
            }
        }
    }
    Ok(())
}
async fn transport(port: u16, u: &reqwest::Url, log: &Logger, label: &str, attempt: usize, limit: Duration) -> Result<u16, Failure> {
    let host = u.host_str().unwrap();
    let authority = format!("{host}:443");
    let mut phase = "LOCAL_TCP";
    let mut phase_started = Instant::now();
    let result = timeout(limit, async {
        let t = Instant::now();
        let mut s = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST,port)).await.map_err(|e|io_failure(phase,e))?;
        log_stage(log,label,attempt,phase,t);
        phase = "CONNECT";
        phase_started = Instant::now();
        let t = phase_started;
        s.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes()).await.map_err(|e|io_failure(phase,e))?;
        let h = headers(&mut s,phase).await?;
        connect_status(&h)?;
        log_stage(log,label,attempt,phase,t);
        phase = "TLS";
        phase_started = Instant::now();
        let t = phase_started;
        let tls = native_tls::TlsConnector::new().map_err(|_|Failure::new("TLS","TLS configuration failed",false))?;
        let mut s = tokio_native_tls::TlsConnector::from(tls).connect(host,s).await
            .map_err(|_|Failure::new("TLS","TLS handshake or certificate verification failed",false))?;
        log_stage(log,label,attempt,phase,t);
        phase = "HTTP";
        phase_started = Instant::now();
        let t = phase_started;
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
    let r = match result {
        Ok(r) => r,
        Err(_) => Err(Failure::new(phase,format!("attempt timeout ({}ms)",limit.as_millis()),true)),
    };
    if let Err(e) = &r {
        log.log(&format!("[{label}] SELFTEST attempt={attempt} phase={} FAILED elapsed_ms={} detail={}",e.phase,phase_started.elapsed().as_millis(),e.detail));
    }
    r
}
pub fn proxy_failure(e: io::Error) -> Failure {
    let phase = if e.to_string() == "proxy listener stopped" { "LISTENER" } else { "ADAPTER" };
    Failure::new(phase, e.to_string(), false)
}
// A normal HTTPS redirect is a transport response, not a business success.
 // No redirect is followed and all subsequent requests still undergo policy checks.
pub fn launch_allowed(code: u16) -> bool { (200..300).contains(&code) || matches!(code, 301 | 302 | 303 | 307 | 308) }
async fn once(p: &Proxy, u: &reqwest::Url, log: &Logger, label: &str, attempt: usize) -> Result<u16, Failure> {
    let started = Instant::now();
    p.validate().map_err(proxy_failure)?;
    log_stage(log,label,attempt,"ADAPTER",started);
    let remain = ATTEMPT_TIMEOUT.saturating_sub(started.elapsed());
    if remain.is_zero() { return Err(Failure::new("ADAPTER","attempt timeout",true)); }
    transport(p.port,u,log,label,attempt,remain).await
}
pub async fn run(p: Arc<Proxy>, raw: String, log: Logger, label: String, chrome: bool) -> Result<u16, Failure> {
    let u = validate_url(&raw)?;
    for attempt in 1..=MAX_ATTEMPTS {
        let policy_started = Instant::now();
        policy(chrome)?;
        log_stage(&log,&label,attempt,"POLICY",policy_started);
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
    #[test] fn policy_reported_case_pac_and_auto_detect() {
        assert_eq!(ie_policy(true,true,true,false).unwrap_err().detail,"IE_PAC_CONFIGURED");
        assert_eq!(ie_policy(true,true,false,false).unwrap_err().detail,"IE_AUTO_DETECT_UNRESOLVED");
        assert!(winhttp_policy(true,1,false).is_ok());
    }
    #[test] fn policy_preserves_system_settings_and_fail_closed() {
        assert!(ie_policy(true,false,false,false).is_ok());
        assert_eq!(ie_policy(false,false,false,false).unwrap_err().detail,"IE_CONFIG_UNVERIFIED");
        assert_eq!(ie_policy(true,false,false,true).unwrap_err().detail,"IE_PROXY_CONFIGURED");
        assert_eq!(winhttp_policy(false,1,false).unwrap_err().detail,"WINHTTP_CONFIG_UNVERIFIED");
        assert_eq!(winhttp_policy(true,3,true).unwrap_err().detail,"WINHTTP_PROXY_CONFIGURED");
        let empty = [0u16]; let text = [65u16,0];
        unsafe {
            assert!(!nonempty_wide(std::ptr::null()));
            assert!(!nonempty_wide(empty.as_ptr()));
            assert!(nonempty_wide(text.as_ptr()));
        }
    }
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
        assert!(launch_allowed(204));
        for code in [301,302,303,307,308] { assert!(launch_allowed(code)); }
        for code in [305,401,403,407,500,503] { assert!(!launch_allowed(code)); }
    }
    #[tokio::test] async fn header_reader_preserves_tunnel() {
        let mut data = &b"HTTP/1.1 200 OK\r\n\r\nTLS"[..];
        assert!(headers(&mut data,"CONNECT").await.is_ok());
        assert_eq!(data,b"TLS");
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    use tokio::net::TcpListener;
    fn logger() -> Logger {
        Logger(Arc::new(std::sync::Mutex::new(std::env::temp_dir().join("ns-selftest-test.log"))))
    }
    #[tokio::test]
    async fn slow_connect_is_bounded_and_retryable() {
        let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut s,_) = l.accept().await.unwrap();
            let _ = headers(&mut s,"CONNECT").await.unwrap();
            std::future::pending::<()>().await;
        });
        let e = transport(port,&validate_url("https://example.com/").unwrap(),&logger(),"test",1,Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(e.phase,"CONNECT");
        assert!(e.retry);
        task.abort();
    }
    #[tokio::test]
    async fn invalid_tls_is_not_retried() {
        let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut s,_) = l.accept().await.unwrap();
            let _ = headers(&mut s,"CONNECT").await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut buf = [0u8;4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"not a TLS record").await;
            let _ = s.shutdown().await;
        });
        let e = transport(port,&validate_url("https://example.com/").unwrap(),&logger(),"test",1,Duration::from_secs(5)).await.unwrap_err();
        assert_eq!(e.phase,"TLS");
        assert!(!e.retry);
        task.await.unwrap();
    }
    #[tokio::test]
    async fn dead_listener_is_not_https_success() {
        let l = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST,0)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let e = transport(port,&validate_url("https://example.com/").unwrap(),&logger(),"test",1,Duration::from_secs(2)).await.unwrap_err();
        assert_eq!(e.phase,"LOCAL_TCP");
    }
    #[test]
    fn console_spawn_exit_and_bad_exe() {
        let cmd = std::env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into());
        let status = std::process::Command::new(cmd).args(["/D","/C","exit 7"]).status().unwrap();
        assert_eq!(status.code(),Some(7));
        let bad = std::env::temp_dir().join("network-switch-no-such-executable-v115.exe");
        assert!(std::process::Command::new(bad).spawn().is_err());
    }
}
