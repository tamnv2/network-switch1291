//! Windows-selected routes for actual destinations, not a fixed test website.
//! No alternate DNS, direct fallback after denial, or implicit credentials.
use hyper::Uri;
use std::{collections::HashMap,io,sync::{Arc,Mutex,OnceLock,atomic::{AtomicUsize,Ordering}},time::Duration};
use tokio::sync::Semaphore;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Kind{Http,Https,Socks4,Socks4a,Socks5}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Route{Direct,Proxy{kind:Kind,host:String,port:u16}}
fn denied(s:&str)->io::Error{io::Error::new(io::ErrorKind::PermissionDenied,s.to_owned())}

#[repr(C)]
struct Ie{auto_detect:i32,pac:*mut u16,proxy:*mut u16,bypass:*mut u16}
#[repr(C)]
struct Info{access:u32,proxy:*mut u16,bypass:*mut u16}
#[repr(C)]
struct Auto{flags:u32,detect_flags:u32,url:*const u16,reserved:*mut std::ffi::c_void,reserved_dword:u32,auto_logon:i32}
#[repr(C)]
struct Entry{proxy:i32,bypass:i32,scheme:i32,host:*mut u16,port:u16}
#[repr(C)]
struct ResultList{count:u32,entries:*mut Entry}
#[repr(C)]
struct AsyncError{result:usize,error:u32}
type Callback=unsafe extern "system" fn(usize,usize,u32,*mut std::ffi::c_void,u32);
#[link(name="winhttp")]
extern "system"{
 fn WinHttpGetIEProxyConfigForCurrentUser(cfg:*mut Ie)->i32;
 fn WinHttpGetDefaultProxyConfiguration(cfg:*mut Info)->i32;
 fn WinHttpOpen(agent:*const u16,access:u32,proxy:*const u16,bypass:*const u16,flags:u32)->usize;
 fn WinHttpCreateProxyResolver(session:usize,resolver:*mut usize)->u32;
 fn WinHttpSetStatusCallback(handle:usize,callback:Option<Callback>,flags:u32,reserved:usize)->usize;
 fn WinHttpGetProxyForUrlEx(resolver:usize,url:*const u16,options:*mut Auto,context:usize)->u32;
 fn WinHttpGetProxyResult(resolver:usize,result:*mut ResultList)->u32;
 fn WinHttpFreeProxyResult(result:*mut ResultList);
 fn WinHttpCloseHandle(handle:usize)->i32;
}
#[link(name="kernel32")]
extern "system"{fn GlobalFree(p:*mut std::ffi::c_void)->*mut std::ffi::c_void;}
unsafe fn string(p:*const u16)->String{if p.is_null(){return String::new()}let mut n=0;while *p.add(n)!=0{n+=1;}String::from_utf16_lossy(std::slice::from_raw_parts(p,n))}
unsafe fn release(p:*mut u16){if !p.is_null(){GlobalFree(p.cast());}}
impl Drop for Ie{fn drop(&mut self){unsafe{release(self.pac);release(self.proxy);release(self.bypass);}}}
impl Drop for Info{fn drop(&mut self){unsafe{release(self.proxy);release(self.bypass);}}}
impl Drop for ResultList{fn drop(&mut self){unsafe{WinHttpFreeProxyResult(self);}}}
struct Handle(usize);
impl Drop for Handle{fn drop(&mut self){if self.0!=0{unsafe{WinHttpCloseHandle(self.0);}}}}
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
const COMPLETE:u32=0x01000000;
const ERROR:u32=0x00200000;
fn callbacks()->&'static Mutex<HashMap<usize,std::sync::mpsc::Sender<Result<(),u32>>>>{
 static S:OnceLock<Mutex<HashMap<usize,std::sync::mpsc::Sender<Result<(),u32>>>>>=OnceLock::new();
 S.get_or_init(||Mutex::new(HashMap::new()))
}
struct Registration(usize);
impl Drop for Registration{fn drop(&mut self){if let Ok(mut c)=callbacks().lock(){c.remove(&self.0);}}}
unsafe extern "system" fn callback(_handle:usize,context:usize,status:u32,info:*mut std::ffi::c_void,len:u32){
 let value=match status{
  COMPLETE=>Ok(()),
  ERROR=>Err(if !info.is_null()&&len as usize>=std::mem::size_of::<AsyncError>(){(*(info.cast::<AsyncError>())).error}else{0}),
  _=>return,
 };
 // Registry uses integers, not borrowed pointers; cancellation/late callbacks cannot dereference freed data.
 if let Ok(mut c)=callbacks().lock(){if let Some(tx)=c.remove(&context){let _=tx.send(value);}}
}
fn normalize_host(host:&str)->String{host.trim_matches(['[',']']).trim_end_matches('.').to_ascii_lowercase()}
fn proxy_route(kind:Kind,host:&str,port:u16,dest:&str)->io::Result<Route>{
 let host=normalize_host(host);
 if port==0||host.is_empty()||host=="localhost"||host==normalize_host(dest)||host.contains('@')||
 host.parse::<std::net::IpAddr>().is_ok_and(|ip|ip.is_loopback()||ip.is_unspecified()||ip.is_multicast()){
  return Err(denied("ROUTE_PROXY_ADDRESS_INVALID"));
 }
 Ok(Route::Proxy{kind,host,port})
}
fn bypasses(raw:&str,dest:&str)->io::Result<bool>{
 let host=normalize_host(dest);
 for rule in raw.split(|c:char|c==';'||c.is_ascii_whitespace()).filter(|s|!s.is_empty()){
  let r=rule.to_ascii_lowercase();
  if r=="<local>"{if !host.contains('.')&&!host.contains(':'){return Ok(true)}continue}
  if r=="*"{return Ok(true)}
  if let Some(suffix)=r.strip_prefix("*."){
   if !suffix.is_empty()&&suffix.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'.'){
    if host.strip_suffix(suffix).is_some_and(|s|s.ends_with('.')){return Ok(true)}continue
   }
  }
  if r.bytes().all(|c|c.is_ascii_alphanumeric()||c==b'-'||c==b'.'){
   if host==r{return Ok(true)}continue
  }
  return Err(denied("ROUTE_BYPASS_UNSUPPORTED"));
 }
 Ok(false)
}
fn parse_proxy(raw:&str,scheme:&str,dest:&str)->io::Result<Route>{
 // Legacy static configuration uses scheme=host:port or a general proxy.
 // A named proxy never turns into DIRECT just because a later item says DIRECT.
 let mut tokens=raw.split(|c:char|c==';'||c.is_ascii_whitespace()).filter(|s|!s.is_empty());
 while let Some(mut token)=tokens.next(){
  let mut kind=Kind::Http;
  match token.to_ascii_uppercase().as_str(){
   "PROXY"|"HTTP"=>token=tokens.next().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?,
   "HTTPS"=>{kind=Kind::Https;token=tokens.next().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?},
   "SOCKS"|"SOCKS5"=>{kind=Kind::Socks5;token=tokens.next().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?},
   "SOCKS4"=>{kind=Kind::Socks4;token=tokens.next().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?},
   "SOCKS4A"=>{kind=Kind::Socks4a;token=tokens.next().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?},
   "DIRECT"|"QUIC"=>return Err(denied("ROUTE_PROXY_DIRECTIVE_UNSUPPORTED")),
   _=>{},
  }
  if let Some((key,value))=token.split_once('='){
   if !key.eq_ignore_ascii_case(scheme){continue}token=value;
  }
  if let Some((prefix,value))=token.split_once("://"){
   kind=match prefix.to_ascii_lowercase().as_str(){
    "http"=>Kind::Http,"https"=>Kind::Https,"socks4"=>Kind::Socks4,"socks4a"=>Kind::Socks4a,
    "socks"|"socks5"|"socks5h"=>Kind::Socks5,_=>return Err(denied("ROUTE_PROXY_SCHEME_UNSUPPORTED")),
   };
   token=value;
  }
  if token.contains('@')||token.contains('/')||token.contains('?')||token.contains('#'){return Err(denied("ROUTE_PROXY_FORMAT"))}
  let parsed:Uri=format!("http://{token}/").parse().map_err(|_|denied("ROUTE_PROXY_FORMAT"))?;
  let a=parsed.authority().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?;
  let default=match kind{Kind::Http=>80,Kind::Https=>443,_=>1080};
  return proxy_route(kind,a.host(),a.port_u16().unwrap_or(default),dest)
 }
 Err(denied("ROUTE_PROXY_FORMAT"))
}
fn configured(proxy:&str,bypass:&str,scheme:&str,dest:&str)->io::Result<Option<Route>>{
 if proxy.trim().is_empty(){return Ok(None)}
 if bypasses(bypass,dest)?{return Ok(Some(Route::Direct))}
 Ok(Some(parse_proxy(proxy,scheme,dest)?))
}
fn merge(a:Option<Route>,b:Option<Route>)->io::Result<Option<Route>>{
 match (a,b){(None,b)=>Ok(b),(a,None)=>Ok(a),(Some(a),Some(b))if a==b=>Ok(Some(a)),_=>Err(denied("ROUTE_POLICY_CONFLICT"))}
}
fn from_entry(proxy:bool,scheme:i32,host:&str,port:u16,dest:&str)->io::Result<Route>{
 if !proxy{return Ok(Route::Direct)}
 let kind=match scheme{1=>Kind::Http,2=>Kind::Https,4=>Kind::Socks5,_=>return Err(denied("ROUTE_PAC_SCHEME_UNSUPPORTED"))};
 proxy_route(kind,host,port,dest)
}
fn modern_pac(url:&str,dest:&str,ie:&Ie)->io::Result<Route>{
 unsafe{
  // Cache session/script in WinHTTP, but resolve each actual URL.
  static SESSION:OnceLock<usize>=OnceLock::new();
  let session=*SESSION.get_or_init(||{
   let h=WinHttpOpen(wide("Network Switch 1291 PAC resolver").as_ptr(),1,std::ptr::null(),std::ptr::null(),0x10000000);
   if h==0{return 0}
   if WinHttpSetStatusCallback(h,Some(callback),COMPLETE|ERROR,0)==usize::MAX{WinHttpCloseHandle(h);return 0}
   h
  });
  if session==0{return Err(denied("ROUTE_PAC_SESSION_FAILED"))}
  let mut h=0usize;
  let code=WinHttpCreateProxyResolver(session,&mut h);
  if code!=0||h==0{return Err(denied(&format!("ROUTE_PAC_RESOLVER_FAILED code={code}")))}
  let handle=Handle(h);
  let pac=!string(ie.pac).trim().is_empty();
  let auto=ie.auto_detect!=0;
  let mut opts=Auto{flags:(if pac{2}else{0})|(if auto{1}else{0}),detect_flags:if auto{3}else{0},url:if pac{ie.pac}else{std::ptr::null()},reserved:std::ptr::null_mut(),reserved_dword:0,auto_logon:0};
  static NEXT:AtomicUsize=AtomicUsize::new(1);
  let id=NEXT.fetch_add(1,Ordering::Relaxed);
  let (tx,rx)=std::sync::mpsc::channel();
  callbacks().lock().map_err(|_|denied("ROUTE_PAC_CALLBACK_FAILED"))?.insert(id,tx);
  let _registration=Registration(id);
  let url=wide(url);
  let code=WinHttpGetProxyForUrlEx(handle.0,url.as_ptr(),&mut opts,id);
  if code!=997{return Err(denied(&format!("ROUTE_PAC_START_FAILED code={code}")))}
  match rx.recv_timeout(Duration::from_secs(12)){
   Ok(Ok(()))=>{},
   Ok(Err(code))=>return Err(denied(&format!("ROUTE_PAC_FAILED code={code}"))),
   Err(_)=>return Err(denied("ROUTE_PAC_TIMEOUT")),
  }
  let mut result:ResultList=std::mem::zeroed();
  let code=WinHttpGetProxyResult(handle.0,&mut result);
  if code!=0||result.count==0||result.entries.is_null(){return Err(denied(&format!("ROUTE_PAC_RESULT_FAILED code={code}")))}
  // Never advance to a different route after a refusal. Windows list order matters.
  let first=&*result.entries;
  from_entry(first.proxy!=0,first.scheme,&string(first.host),first.port,dest)
 }
}
fn resolve(url:&str,scheme:&str,dest:&str)->io::Result<Route>{
 unsafe{
  let mut ie:Ie=std::mem::zeroed();
  if WinHttpGetIEProxyConfigForCurrentUser(&mut ie)==0{return Err(denied("ROUTE_IE_UNAVAILABLE"))}
  let mut sys:Info=std::mem::zeroed();
  if WinHttpGetDefaultProxyConfiguration(&mut sys)==0{return Err(denied("ROUTE_WINHTTP_UNAVAILABLE"))}
  let system=match sys.access{
   1 if string(sys.proxy).trim().is_empty()=>None,
   3=>Some(configured(&string(sys.proxy),&string(sys.bypass),scheme,dest)?.ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?),
   _=>return Err(denied("ROUTE_POLICY_UNRESOLVED")),
  };
  let static_route=configured(&string(ie.proxy),&string(ie.bypass),scheme,dest)?;
  let mut selected=if !string(ie.pac).trim().is_empty()||ie.auto_detect!=0{
   merge(Some(modern_pac(url,dest,&ie)?),static_route)?
  }else{static_route};
  selected=merge(selected,system)?;
  for name in [if scheme=="https"{"HTTPS_PROXY"}else{"HTTP_PROXY"},"ALL_PROXY"]{
   if let Some(value)=std::env::var_os(name){
    if !value.is_empty(){selected=merge(selected,Some(parse_proxy(value.to_str().ok_or_else(||denied("ROUTE_PROXY_FORMAT"))?,scheme,dest)?))?}
   }
  }
  Ok(selected.unwrap_or(Route::Direct))
 }
}
pub async fn for_request(url:String,scheme:String,dest:String)->io::Result<Route>{
 static LIMIT:OnceLock<Arc<Semaphore>>=OnceLock::new();
 let limit=LIMIT.get_or_init(||Arc::new(Semaphore::new(2))).clone();
 tokio::time::timeout(Duration::from_secs(15),async move{
  let permit=limit.acquire_owned().await.map_err(|_|denied("ROUTE_RESOLVER_CLOSED"))?;
  tokio::task::spawn_blocking(move||{let _permit=permit;resolve(&url,&scheme,&dest)}).await.map_err(|_|denied("ROUTE_RESOLVER_FAILED"))?
 }).await.map_err(|_|denied("ROUTE_RESOLVER_TIMEOUT"))?
}
#[cfg(test)]
mod tests{
 use super::*;
 const D:&str="service.example.com";
 #[test]fn generic_routes(){
  for (raw,kind,port) in [("proxy.example:8080",Kind::Http,8080),("HTTPS proxy.example:443",Kind::Https,443),("SOCKS4 proxy.example:1080",Kind::Socks4,1080),("socks4a://proxy.example:1080",Kind::Socks4a,1080),("socks5://proxy.example:1080",Kind::Socks5,1080)]{
   assert_eq!(parse_proxy(raw,"https",D).unwrap(),Route::Proxy{kind,host:"proxy.example".into(),port});
  }
  assert_eq!(parse_proxy("http=other.example:80;https=https://proxy.example:443","https",D).unwrap(),Route::Proxy{kind:Kind::Https,host:"proxy.example".into(),port:443});
  assert_eq!(from_entry(false,0,"",0,D).unwrap(),Route::Direct);
  assert_eq!(from_entry(true,4,"proxy.example",1080,D).unwrap(),Route::Proxy{kind:Kind::Socks5,host:"proxy.example".into(),port:1080});
 }
 #[test]fn policy_guards(){
  for value in ["DIRECT","localhost:8080","127.0.0.1:8080","user:password@proxy.example:80","quic://proxy.example:443","service.example.com:443"]{assert!(parse_proxy(value,"https",D).is_err(),"{value}")}
  assert!(merge(Some(Route::Direct),Some(parse_proxy("proxy.example:80","https",D).unwrap())).is_err());
  assert!(bypasses("*.example.com",D).unwrap());
  assert!(!bypasses("*.bad.example.com",D).unwrap());
  assert!(bypasses("<unknown>",D).is_err());
  assert!(from_entry(true,99,"proxy.example",443,D).is_err());
 }
 #[test]fn cancelled_callback_is_safe(){
  let id=usize::MAX;
  let (tx,rx)=std::sync::mpsc::channel();
  callbacks().lock().unwrap().insert(id,tx);
  drop(Registration(id));
  unsafe{callback(0,id,COMPLETE,std::ptr::null_mut(),0)}
  assert!(rx.try_recv().is_err());
 }
}
