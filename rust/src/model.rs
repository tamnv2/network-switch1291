use serde::{Serialize, Deserialize};
use sha2::{Digest, Sha256};
use std::{path::{Path,PathBuf}, io, fs, net::Ipv4Addr};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App { pub path:String, #[serde(default)] pub chrome:bool, #[serde(default)] pub wifi:bool, #[serde(default)] pub port:u16 }
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode { Light, Dark, #[default] Auto }
impl ThemeMode { pub fn is_dark(self, hour: u16)->bool { match self { Self::Light=>false, Self::Dark=>true, Self::Auto=>hour<6||hour>=18 } } }
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Config { #[serde(default)] pub it_permission_confirmed:bool, #[serde(default)] pub apps:Vec<App>, #[serde(default)] pub theme:ThemeMode }
pub fn name(p:&str)->&str { p.rsplit(['\\','/']).next().unwrap_or(p) }
pub fn is_chrome(p:&str)->bool { name(p).eq_ignore_ascii_case("chrome.exe") }
pub fn chrome_args(proxy:&str)->Vec<String>{vec![format!("--proxy-server={proxy}")]}
pub fn key(p:&str)->String { p.to_lowercase() }
pub fn shortcut_id(p:&str)->u64 { let bytes=Sha256::digest(key(p).as_bytes()); u64::from_be_bytes(bytes[..8].try_into().unwrap()) }
pub fn shortcut_arg(p:&str)->String {format!("--launch-app={:016x}",shortcut_id(p))}
pub fn parse_shortcut(args:&[String])->Option<u64>{ args.iter().find_map(|a|{let s=a.strip_prefix("--launch-app=")?; if s.len()!=16{return None} u64::from_str_radix(s,16).ok()}) }
pub fn shortcut_filename(p:&str)->String{let n=name(p);let stem=n.rsplit_once('.').map(|v|v.0).unwrap_or(n);format!("{} - Network Switch {:016x}.lnk",stem.chars().take(55).collect::<String>(),shortcut_id(p))}
pub fn valid_exe(p:&str)->Option<String>{let p=PathBuf::from(p.trim().trim_matches('"'));if !p.is_file()||!p.extension()?.to_string_lossy().eq_ignore_ascii_case("exe"){return None} let p=if p.is_absolute(){p}else{std::env::current_dir().ok()?.join(p)};Some(p.to_string_lossy().into_owned())}
pub fn chrome_path()->Option<String>{["LOCALAPPDATA","ProgramFiles","ProgramFiles(x86)","ProgramW6432"].into_iter().filter_map(|k|std::env::var_os(k)).find_map(|p|valid_exe(&PathBuf::from(p).join("Google/Chrome/Application/chrome.exe").to_string_lossy()))}
pub fn load(p:&Path)->io::Result<Config>{match fs::read(p){Ok(b)=>serde_json::from_slice(&b).map_err(io::Error::other),Err(e) if e.kind()==io::ErrorKind::NotFound=>Ok(Config::default()),Err(e)=>Err(e)}}
pub fn normalize(c:&mut Config){let mut seen=std::collections::HashSet::new();for a in &mut c.apps{a.chrome=is_chrome(&a.path);}c.apps.retain(|a|seen.insert(key(&a.path)));}
pub fn backup_before_migration(p:&Path)->io::Result<()> {
    use std::io::Write;
    let original=match fs::read(p){Ok(v)=>v,Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e)};
    let stamp=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    let backup=p.with_extension(format!("json.pre-migration.{}.{stamp}.bak",std::process::id()));
    let mut out=fs::OpenOptions::new().write(true).create_new(true).open(&backup)?;
    out.write_all(&original)?;
    out.sync_all()
}
pub fn save(p:&Path,c:&Config)->io::Result<()>{let t=p.with_extension("json.tmp");let data=serde_json::to_vec_pretty(c).map_err(io::Error::other)?;fs::write(&t,data)?;fs::rename(&t,p)}
pub fn public_ip(ip:Ipv4Addr)->bool{let [a,b,c,_]=ip.octets(); !(a==0||a==10||a==127||a>=224||(a==100&&(64..=127).contains(&b))||(a==169&&b==254)||(a==172&&(16..=31).contains(&b))||(a==192&&(b==168||(b==0&&(c==0||c==2))))||(a==198&&(b==18||b==19||(b==51&&c==100)))||(a==203&&b==0&&c==113))}
#[cfg(test)] mod tests {use super::*;
#[test] fn theme_schedule(){assert!(ThemeMode::Auto.is_dark(5));assert!(!ThemeMode::Auto.is_dark(6));assert!(!ThemeMode::Auto.is_dark(17));assert!(ThemeMode::Auto.is_dark(18));assert!(!ThemeMode::Light.is_dark(23));assert!(ThemeMode::Dark.is_dark(12));let c:Config=serde_json::from_str("{}").unwrap();assert_eq!(c.theme,ThemeMode::Auto);}
#[test] fn limits(){for p in ["0.1.2.3","127.0.0.1","192.168.8.1","10.1.1.1","100.64.1.2","169.254.1.1","224.1.1.1","203.0.113.1","192.0.2.1"]{assert!(!public_ip(p.parse().unwrap()))}assert!(public_ip("8.8.8.8".parse().unwrap()));}
#[test] fn shortcut(){let p=r"D:\Apps\Example.exe";assert_eq!(parse_shortcut(&[shortcut_arg(p)]),Some(shortcut_id(p)));assert_eq!(shortcut_id(p),shortcut_id(&p.to_uppercase()));assert_eq!(parse_shortcut(&["--launch-app=bad".into()]),None);}
#[test] fn chrome(){assert!(is_chrome(r"C:\Chrome\CHROME.EXE"));assert_eq!(chrome_args("http://127.0.0.1:1234"),vec!["--proxy-server=http://127.0.0.1:1234"]);}
#[test] fn config_compat(){let mut c:Config=serde_json::from_str(r#"{"it_permission_confirmed":true,"apps":[{"path":"C:/Chrome/chrome.exe","chrome":false,"wifi":true,"port":51292},{"path":"c:/chrome/chrome.exe","chrome":true,"wifi":true}]}"#).unwrap();normalize(&mut c);assert_eq!(c.apps.len(),1);assert!(c.apps[0].chrome);assert_eq!(c.apps[0].port,51292);assert!(c.it_permission_confirmed);}
}
