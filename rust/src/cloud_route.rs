//! Scoped Cloud Run upstream compatibility. Windows determines the permitted
//! route. A required proxy is an actual upstream, never an authorization token.
//! The selected Wi-Fi interface is still used; no Ethernet/direct fallback.
use std::{io, sync::{Arc,OnceLock}, time::Duration};
use tokio::sync::Semaphore;
use hyper::Uri;

pub const HOST:&str="pfd1291-netprobe-78092201115.asia-southeast1.run.app";
pub const URL:&str="https://pfd1291-netprobe-78092201115.asia-southeast1.run.app/";
pub fn matches(host:&str,port:u16)->bool{port==443 && host.trim_end_matches('.').eq_ignore_ascii_case(HOST)}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum Route{Direct, HttpProxy{host:String,port:u16}}
fn policy_err(s:&str)->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,s.to_owned())}

#[repr(C)]
struct Ie{auto_detect:i32,pac:*mut u16,proxy:*mut u16,bypass:*mut u16}
#[repr(C)]
struct Info{access:u32,proxy:*mut u16,bypass:*mut u16}
#[repr(C)]
struct Auto{flags:u32,detect_flags:u32,url:*const u16,reserved:*mut std::ffi::c_void,reserved_dword:u32,auto_logon:i32}
#[link(name="winhttp")]
extern "system"{
    fn WinHttpGetIEProxyConfigForCurrentUser(cfg:*mut Ie)->i32;
    fn WinHttpGetDefaultProxyConfiguration(cfg:*mut Info)->i32;
    fn WinHttpOpen(agent:*const u16,access:u32,proxy:*const u16,bypass:*const u16,flags:u32)->usize;
    fn WinHttpGetProxyForUrl(session:usize,url:*const u16,options:*mut Auto,result:*mut Info)->i32;
}
#[link(name="kernel32")]
extern "system"{fn GlobalFree(p:*mut std::ffi::c_void)->*mut std::ffi::c_void;}
unsafe fn string(p:*const u16)->String{
    if p.is_null(){return String::new();}
    let mut n=0;while *p.add(n)!=0{n+=1;}
    String::from_utf16_lossy(std::slice::from_raw_parts(p,n))
}
unsafe fn release(p:*mut u16){if !p.is_null(){GlobalFree(p.cast());}}
impl Drop for Ie{fn drop(&mut self){unsafe{release(self.pac);release(self.proxy);release(self.bypass);}}}
impl Drop for Info{fn drop(&mut self){unsafe{release(self.proxy);release(self.bypass);}}}
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}

// Interpret Windows' documented host wildcard list for this HTTPS origin.
// Do not interpret a complex/unknown rule as permission to go direct.
fn bypasses(raw:&str)->io::Result<bool>{
    for rule in raw.split(|c:char|c==';'||c.is_ascii_whitespace()).filter(|s|!s.is_empty()){
        let rule=rule.to_ascii_lowercase();
        if rule=="<local>"{continue;}
        if rule=="*"{return Ok(true);}
        if let Some(suffix)=rule.strip_prefix("*."){
            if !suffix.is_empty() && suffix.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'.'){
                if HOST.strip_suffix(suffix).is_some_and(|s|s.ends_with('.')){return Ok(true);}
                continue;
            }
        }
        if rule.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'.'){
            if HOST==rule{return Ok(true);}
            continue;
        }
        // A proxy-only decision is not overridden by an unrecognized bypass rule.
        return Err(policy_err("CLOUD_ROUTE_BYPASS_UNSUPPORTED"));
    }
    Ok(false)
}

fn parse_proxy(raw:&str)->io::Result<Route>{
    // WinHTTP emits [scheme=][scheme://]host[:port], separated by space/semicolon.
    // Use the first applicable entry; no fallback to DIRECT or a different route.
    let mut tokens=raw.split(|c:char|c==';'||c.is_ascii_whitespace()).filter(|s|!s.is_empty());
    while let Some(mut token)=tokens.next(){
        if token.eq_ignore_ascii_case("PROXY"){
            token=tokens.next().ok_or_else(||policy_err("CLOUD_ROUTE_PROXY_FORMAT"))?;
        }else if ["DIRECT","SOCKS","SOCKS4","SOCKS5","HTTPS","HTTP","QUIC"].iter().any(|p|token.eq_ignore_ascii_case(p)){
            return Err(policy_err("CLOUD_ROUTE_PROXY_FORMAT"));
        }
        if let Some((scheme,value))=token.split_once('='){
            if !scheme.eq_ignore_ascii_case("https"){continue;}
            token=value;
        }
        if let Some((scheme,value))=token.split_once("://"){
            if !scheme.eq_ignore_ascii_case("http"){return Err(policy_err("CLOUD_ROUTE_PROXY_SCHEME_UNSUPPORTED"));}
            token=value;
        }
        if token.contains('@')||token.contains('/')||token.contains('?')||token.contains('#'){
            return Err(policy_err("CLOUD_ROUTE_PROXY_FORMAT"));
        }
        let parsed:Uri=format!("http://{token}/").parse().map_err(|_|policy_err("CLOUD_ROUTE_PROXY_FORMAT"))?;
        let a=parsed.authority().ok_or_else(||policy_err("CLOUD_ROUTE_PROXY_FORMAT"))?;
        let host=a.host().trim_matches(['[',']']).to_ascii_lowercase();
        let port=match a.port(){Some(p)=>p.as_u16(),None=>80};
        if port==0||host.is_empty()||host=="localhost"||host.trim_end_matches('.').eq_ignore_ascii_case(HOST)||host.parse::<std::net::IpAddr>().is_ok_and(|ip|ip.is_loopback()||ip.is_unspecified()||ip.is_multicast()){
            return Err(policy_err("CLOUD_ROUTE_PROXY_FORMAT"));
        }
        return Ok(Route::HttpProxy{host,port});
    }
    Err(policy_err("CLOUD_ROUTE_PROXY_FORMAT"))
}
fn configured(proxy:&str,bypass:&str)->io::Result<Option<Route>>{
    if proxy.trim().is_empty(){return Ok(None);}
    if bypasses(bypass)?{return Ok(Some(Route::Direct));}
    Ok(Some(parse_proxy(proxy)?))
}
fn effective(access:u32,proxy:&str,bypass:&str)->io::Result<Route>{
    match access{
        1 if proxy.trim().is_empty()=>Ok(Route::Direct),
        3=>configured(proxy,bypass)?.ok_or_else(||policy_err("CLOUD_ROUTE_PROXY_FORMAT")),
        _=>Err(policy_err("CLOUD_ROUTE_POLICY_UNRESOLVED")),
    }
}
// A separately configured required upstream must not be silently discarded.
// A Windows default DIRECT value is not a required upstream proxy.
fn merge(selected:Option<Route>,other:Option<Route>)->io::Result<Option<Route>>{
    match (selected,other){
        (None,b)=>Ok(b),
        (a,None)=>Ok(a),
        (Some(a),Some(b)) if a==b=>Ok(Some(a)),
        _=>Err(policy_err("CLOUD_ROUTE_POLICY_CONFLICT")),
    }
}

fn resolve()->io::Result<Route>{
    unsafe{
        let mut ie:Ie=std::mem::zeroed();
        if WinHttpGetIEProxyConfigForCurrentUser(&mut ie)==0{
            return Err(policy_err("CLOUD_ROUTE_IE_UNAVAILABLE"));
        }
        let mut sys:Info=std::mem::zeroed();
        if WinHttpGetDefaultProxyConfiguration(&mut sys)==0{
            return Err(policy_err("CLOUD_ROUTE_WINHTTP_UNAVAILABLE"));
        }
        let system=match sys.access{
            1 if string(sys.proxy).trim().is_empty()=>None,
            3=>Some(effective(sys.access,&string(sys.proxy),&string(sys.bypass))?),
            _=>return Err(policy_err("CLOUD_ROUTE_POLICY_UNRESOLVED")),
        };
        let pac=!string(ie.pac).trim().is_empty();
        let auto=ie.auto_detect!=0;
        let selected=if pac||auto{
            // Use the configured Windows PAC/discovery combination in one call.
            // Windows applies its own discovery order; failure is not permission to go direct.
            // No credentials are automatically supplied to download a PAC script.
            static SESSION:OnceLock<usize>=OnceLock::new();
            let session=*SESSION.get_or_init(||WinHttpOpen(wide("Network Switch 1291 PAC resolver").as_ptr(),1,std::ptr::null(),std::ptr::null(),0));
            if session==0{return Err(policy_err("CLOUD_ROUTE_WINHTTP_SESSION_FAILED"));}
            let mut opts=Auto{flags:(if pac{2}else{0})|(if auto{1}else{0}),detect_flags:if auto{3}else{0},url:if pac{ie.pac}else{std::ptr::null()},reserved:std::ptr::null_mut(),reserved_dword:0,auto_logon:0};
            let mut info:Info=std::mem::zeroed();
            if WinHttpGetProxyForUrl(session,wide(URL).as_ptr(),&mut opts,&mut info)==0{
                let code=io::Error::last_os_error().raw_os_error().unwrap_or(0);
                return Err(policy_err(&format!("CLOUD_ROUTE_PAC_RESOLUTION_FAILED os_code={code}")));
            }
            let route=effective(info.access,&string(info.proxy),&string(info.bypass))?;
            // If there is also an explicit static proxy, do not discard a conflicting
            // configuration. No separate probing or guessing alternate destinations.
            merge(Some(route),configured(&string(ie.proxy),&string(ie.bypass))?)?
        }else{
            configured(&string(ie.proxy),&string(ie.bypass))?
        };
        let mut route=merge(selected,system)?;
        // Preserve inherited HTTPS/ALL proxy intent if present. Do not use values
        // copied from the child process or report proxy hosts/credentials in logs.
        for name in ["HTTPS_PROXY","ALL_PROXY"]{
            if let Some(raw)=std::env::var_os(name){
                if !raw.is_empty(){
                    let value=raw.to_str().ok_or_else(||policy_err("CLOUD_ROUTE_PROXY_FORMAT"))?;
                    route=merge(route,Some(parse_proxy(value)?))?;
                }
            }
        }
        Ok(route.unwrap_or(Route::Direct))
    }
}

pub async fn resolve_for_connect()->io::Result<Route>{
    static LIMIT:OnceLock<Arc<Semaphore>>=OnceLock::new();
    let limit=LIMIT.get_or_init(||Arc::new(Semaphore::new(2))).clone();
    tokio::time::timeout(Duration::from_secs(15),async move{
        let permit=limit.acquire_owned().await.map_err(|_|policy_err("CLOUD_ROUTE_RESOLVER_CLOSED"))?;
        tokio::task::spawn_blocking(move||{let _permit=permit;resolve()}).await.map_err(|_|policy_err("CLOUD_ROUTE_RESOLVER_FAILED"))?
    }).await.map_err(|_|policy_err("CLOUD_ROUTE_PAC_TIMEOUT"))?
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn scope(){
        assert!(matches(HOST,443));assert!(matches(&HOST.to_uppercase(),443));
        assert!(!matches("other.run.app",443));assert!(!matches(HOST,80));
        assert!(!matches(&format!("{HOST}.example.org"),443));
    }
    #[test]fn windows_proxy_formats(){
        let expected=Route::HttpProxy{host:"proxy.example".into(),port:8080};
        assert_eq!(parse_proxy("proxy.example:8080").unwrap(),expected);
        assert_eq!(parse_proxy("http=other.example:80;https=http://proxy.example:8080").unwrap(),expected);
        assert_eq!(parse_proxy("proxy.example:8080;DIRECT").unwrap(),expected);
        for bad in ["https://proxy.example:443","socks5://proxy.example:1080","localhost:3128","127.0.0.1:8080","user:pass@proxy.example:80","DIRECT","SOCKS proxy.example:1080","HTTPS proxy.example:443","http=only-http.example:80"]{
            assert!(parse_proxy(bad).is_err(),"{bad}");
        }
    }
    #[test]fn no_policy_override(){
        let proxy=parse_proxy("proxy.example:8080").unwrap();
        assert_eq!(effective(1,"","").unwrap(),Route::Direct);
        assert_eq!(effective(3,"proxy.example:8080","<local>").unwrap(),proxy);
        assert!(merge(Some(Route::Direct),Some(proxy.clone())).is_err());
        assert!(effective(3,"","").is_err());
        assert!(effective(1,"proxy.example:8080","").is_err());
        assert!(merge(Some(proxy.clone()),None).is_ok());
        assert_eq!(configured("proxy.example:8080","*.run.app").unwrap(),Some(Route::Direct));
        assert!(configured("proxy.example:8080","<unknown>").is_err());
    }
}
