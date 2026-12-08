//! Evaluate Windows' effective proxy decision per destination. Never override PAC or
//! select a direct route when Windows requires an upstream proxy.
use std::{io, sync::{Arc, OnceLock}, time::Duration};
use tokio::sync::Semaphore;
#[repr(C)]
struct Ie { auto_detect:i32, pac:*mut u16, proxy:*mut u16, bypass:*mut u16 }
#[repr(C)]
struct Info { access:u32, proxy:*mut u16, bypass:*mut u16 }
#[repr(C)]
struct Auto { flags:u32, detect_flags:u32, url:*const u16, reserved:*mut std::ffi::c_void, reserved_dword:u32, auto_logon:i32 }
#[link(name="winhttp")]
extern "system" {
    fn WinHttpGetIEProxyConfigForCurrentUser(cfg:*mut Ie)->i32;
    fn WinHttpGetDefaultProxyConfiguration(cfg:*mut Info)->i32;
    fn WinHttpOpen(agent:*const u16, access:u32, proxy:*const u16, bypass:*const u16, flags:u32)->usize;
    fn WinHttpGetProxyForUrl(session:usize,url:*const u16,options:*mut Auto,result:*mut Info)->i32;
}
#[link(name="kernel32")]
extern "system" {fn GlobalFree(p:*mut std::ffi::c_void)->*mut std::ffi::c_void;}
unsafe fn nonempty(p:*const u16)->bool { !p.is_null() && *p!=0 }
unsafe fn release(p:*mut u16){if !p.is_null(){GlobalFree(p.cast());}}
impl Drop for Ie {fn drop(&mut self){unsafe{release(self.pac);release(self.proxy);release(self.bypass);}}}
impl Drop for Info {fn drop(&mut self){unsafe{release(self.proxy);release(self.bypass);}}}
fn denied(reason:&str)->io::Error {io::Error::new(io::ErrorKind::PermissionDenied,reason)}
fn resolved(ok:bool,access:u32,proxy:bool)->io::Result<()>{
    if !ok {return Err(denied("PAC_RESOLUTION_UNVERIFIED"));}
    if access!=1 || proxy {return Err(denied("WINDOWS_UPSTREAM_PROXY_REQUIRED"));}
    Ok(())
}
pub fn launch_environment(chrome:bool)->io::Result<()>{
    if ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"].iter().any(|k|std::env::var_os(k).is_some_and(|v|!v.is_empty())) {return Err(denied("INHERITED_PROXY_ENV"));}
    if chrome {
        use winreg::{RegKey,enums::{HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE,KEY_READ,KEY_WOW64_32KEY,KEY_WOW64_64KEY}};
        for hive in [HKEY_CURRENT_USER,HKEY_LOCAL_MACHINE] {
            for view in [KEY_WOW64_32KEY,KEY_WOW64_64KEY] {
                match RegKey::predef(hive).open_subkey_with_flags(r"Software\Policies\Google\Chrome",KEY_READ|view){
                    Ok(k)=>for name in ["ProxyMode","ProxyServer","ProxyPacUrl","ProxyBypassList","ProxySettings"] {
                        match k.get_raw_value(name) {
                            Ok(_)=>return Err(denied("CHROME_MANAGED_PROXY")),
                            Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
                            Err(_)=>return Err(denied("CHROME_POLICY_UNVERIFIED")),
                        }
                    },
                    Err(e) if e.kind()==io::ErrorKind::NotFound=>{},
                    Err(_)=>return Err(denied("CHROME_POLICY_UNVERIFIED")),
                }
            }
        }
    }
    Ok(())
}
fn resolve(url:&str)->io::Result<()> {
    launch_environment(false)?;
    unsafe{
        let mut ie:Ie=std::mem::zeroed();
        if WinHttpGetIEProxyConfigForCurrentUser(&mut ie)==0{return Err(denied("IE_CONFIG_UNVERIFIED"));}
        let mut sys:Info=std::mem::zeroed();
        if WinHttpGetDefaultProxyConfiguration(&mut sys)==0{return Err(denied("WINHTTP_CONFIG_UNVERIFIED"));}
        if sys.access!=1 || nonempty(sys.proxy) || nonempty(ie.proxy) {return Err(denied("STATIC_PROXY_CONFIGURED"));}
        let pac=nonempty(ie.pac);
        let auto=ie.auto_detect!=0;
        if !pac && !auto{return Ok(());}
        // Reuse a WinHTTP session so the Windows resolver can cache PAC discovery.
        static SESSION:OnceLock<usize>=OnceLock::new();
        let session=*SESSION.get_or_init(||{
            let agent:Vec<u16>="Network Switch 1291 PAC resolver".encode_utf16().chain(Some(0)).collect();
            WinHttpOpen(agent.as_ptr(),1,std::ptr::null(),std::ptr::null(),0)
        });
        if session==0{return Err(denied("WINHTTP_SESSION_FAILED"));}
        let wide:Vec<u16>=url.encode_utf16().chain(Some(0)).collect();
        let mut result:Info=std::mem::zeroed();
        let mut options=Auto{flags:(if auto{1}else{0})|(if pac{2}else{0}),detect_flags:if auto{3}else{0},url:if pac{ie.pac}else{std::ptr::null()},reserved:std::ptr::null_mut(),reserved_dword:0,auto_logon:0};
        let ok=WinHttpGetProxyForUrl(session,wide.as_ptr(),&mut options,&mut result)!=0;
        // If explicit PAC is also configured, independently ensure it permits DIRECT.
        // No fallback on failure, authentication or a proxy-required decision.
        resolved(ok,result.access,nonempty(result.proxy))?;
        if pac && auto{
            let mut explicit:Info=std::mem::zeroed();
            options.flags=2;options.detect_flags=0;
            let ok=WinHttpGetProxyForUrl(session,wide.as_ptr(),&mut options,&mut explicit)!=0;
            resolved(ok,explicit.access,nonempty(explicit.proxy))?;
        }
        Ok(())
    }
}
pub async fn check(url:String)->io::Result<()>{
    static LIMIT:OnceLock<Arc<Semaphore>>=OnceLock::new();
    let semaphore=LIMIT.get_or_init(||Arc::new(Semaphore::new(4))).clone();
    tokio::time::timeout(Duration::from_secs(8),async move{
        let permit=semaphore.acquire_owned().await.map_err(|_|denied("PAC_WORKER_CLOSED"))?;
        tokio::task::spawn_blocking(move||{let _permit=permit;resolve(&url)}).await.map_err(|_|denied("PAC_WORKER_FAILED"))?
    }).await.map_err(|_|denied("PAC_RESOLUTION_TIMEOUT"))?
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn effective_direct_only(){
        assert!(resolved(true,1,false).is_ok());
        assert!(resolved(true,3,true).is_err());
        assert!(resolved(true,1,true).is_err());
        assert!(resolved(false,1,false).is_err());
    }
}
