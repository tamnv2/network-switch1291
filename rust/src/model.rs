use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub path: String,
    #[serde(default)]
    pub chrome: bool,
    #[serde(default)]
    pub wifi: bool,
    #[serde(default)]
    pub port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub shared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest_url: Option<String>,
}
fn is_false(v: &bool) -> bool {
    !*v
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyMode {
    Default,
    Separate,
    Shared,
}
impl ProxyMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Mặc định Windows",
            Self::Separate => "Proxy riêng",
            Self::Shared => "Proxy dùng chung",
        }
    }
}
impl App {
    pub fn mode(&self) -> ProxyMode {
        if !self.wifi {
            ProxyMode::Default
        } else if self.shared {
            ProxyMode::Shared
        } else {
            ProxyMode::Separate
        }
    }
    pub fn set_mode(&mut self, mode: ProxyMode) {
        self.wifi = mode != ProxyMode::Default;
        self.shared = mode == ProxyMode::Shared;
    }
}
// Weak references never keep a listener alive. Each application owns its Arc.
pub struct SharedRegistry<K, V> {
    entries: std::collections::HashMap<K, std::sync::Weak<V>>,
}
impl<K, V> Default for SharedRegistry<K, V> {
    fn default() -> Self {
        Self {
            entries: std::collections::HashMap::new(),
        }
    }
}
impl<K: Eq + std::hash::Hash, V> SharedRegistry<K, V> {
    pub fn acquire<E>(
        &mut self,
        key: K,
        create: impl FnOnce() -> Result<std::sync::Arc<V>, E>,
    ) -> Result<std::sync::Arc<V>, E> {
        if let Some(v) = self.entries.get(&key).and_then(std::sync::Weak::upgrade) {
            return Ok(v);
        }
        let v = create()?;
        self.entries.insert(key, std::sync::Arc::downgrade(&v));
        Ok(v)
    }
    pub fn prune(&mut self) {
        self.entries.retain(|_, v| v.strong_count() > 0);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    Dark,
    #[default]
    Auto,
}
impl ThemeMode {
    pub fn is_dark(self, hour: u16) -> bool {
        match self {
            Self::Light => false,
            Self::Dark => true,
            Self::Auto => !(6..18).contains(&hour),
        }
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub it_permission_confirmed: bool,
    #[serde(default)]
    pub apps: Vec<App>,
    #[serde(default)]
    pub theme: ThemeMode,
}
pub fn name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}
pub fn is_chrome(p: &str) -> bool {
    name(p).eq_ignore_ascii_case("chrome.exe")
}
pub fn chrome_args(proxy: &str) -> Vec<String> {
    vec![format!("--proxy-server={proxy}")]
}
pub fn key(p: &str) -> String {
    p.to_lowercase()
}
pub fn shortcut_id(p: &str) -> u64 {
    let bytes = Sha256::digest(key(p).as_bytes());
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
}
pub fn shortcut_arg(p: &str) -> String {
    format!("--launch-app={:016x}", shortcut_id(p))
}
pub fn parse_shortcut(args: &[String]) -> Option<u64> {
    args.iter().find_map(|a| {
        let s = a.strip_prefix("--launch-app=")?;
        if s.len() != 16 {
            return None;
        }
        u64::from_str_radix(s, 16).ok()
    })
}
pub fn shortcut_filename(p: &str) -> String {
    let n = name(p);
    let stem = n.rsplit_once('.').map(|v| v.0).unwrap_or(n);
    format!(
        "{} - Network Switch {:016x}.lnk",
        stem.chars().take(55).collect::<String>(),
        shortcut_id(p)
    )
}
pub fn valid_exe(p: &str) -> Option<String> {
    let p = PathBuf::from(p.trim().trim_matches('"'));
    if !p.is_file() || !p.extension()?.to_string_lossy().eq_ignore_ascii_case("exe") {
        return None;
    }
    let p = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    Some(p.to_string_lossy().into_owned())
}
pub fn chrome_path() -> Option<String> {
    [
        "LOCALAPPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
    ]
    .into_iter()
    .filter_map(std::env::var_os)
    .find_map(|p| {
        valid_exe(
            &PathBuf::from(p)
                .join("Google/Chrome/Application/chrome.exe")
                .to_string_lossy(),
        )
    })
}
pub fn load(p: &Path) -> io::Result<Config> {
    match fs::read(p) {
        Ok(b) => serde_json::from_slice(&b).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e),
    }
}
pub fn normalize(c: &mut Config) {
    let mut seen = std::collections::HashSet::new();
    for a in &mut c.apps {
        a.chrome = is_chrome(&a.path);
    }
    c.apps.retain(|a| seen.insert(key(&a.path)));
}
pub fn backup_before_migration(p: &Path) -> io::Result<()> {
    use std::io::Write;
    let original = match fs::read(p) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let backup = p.with_extension(format!(
        "json.pre-migration.{}.{stamp}.bak",
        std::process::id()
    ));
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup)?;
    out.write_all(&original)?;
    out.sync_all()
}
pub fn save(p: &Path, c: &Config) -> io::Result<()> {
    let t = p.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(c).map_err(io::Error::other)?;
    fs::write(&t, data)?;
    fs::rename(&t, p)
}
pub fn public_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2))))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn theme_schedule() {
        assert!(ThemeMode::Auto.is_dark(5));
        assert!(!ThemeMode::Auto.is_dark(6));
        assert!(!ThemeMode::Auto.is_dark(17));
        assert!(ThemeMode::Auto.is_dark(18));
        assert!(!ThemeMode::Light.is_dark(23));
        assert!(ThemeMode::Dark.is_dark(12));
        let c: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(c.theme, ThemeMode::Auto);
    }
    #[test]
    fn limits() {
        for p in [
            "0.1.2.3",
            "127.0.0.1",
            "192.168.8.1",
            "10.1.1.1",
            "100.64.1.2",
            "169.254.1.1",
            "224.1.1.1",
            "203.0.113.1",
            "192.0.2.1",
        ] {
            assert!(!public_ip(p.parse().unwrap()))
        }
        assert!(public_ip("8.8.8.8".parse().unwrap()));
    }
    #[test]
    fn shortcut() {
        let p = r"D:\Apps\Example.exe";
        assert_eq!(parse_shortcut(&[shortcut_arg(p)]), Some(shortcut_id(p)));
        assert_eq!(shortcut_id(p), shortcut_id(&p.to_uppercase()));
        assert_eq!(parse_shortcut(&["--launch-app=bad".into()]), None);
    }
    #[test]
    fn chrome() {
        assert!(is_chrome(r"C:\Chrome\CHROME.EXE"));
        assert_eq!(
            chrome_args("http://127.0.0.1:1234"),
            vec!["--proxy-server=http://127.0.0.1:1234"]
        );
    }
    #[test]
    fn config_compat() {
        let mut c:Config=serde_json::from_str(r#"{"it_permission_confirmed":true,"apps":[{"path":"C:/Chrome/chrome.exe","chrome":false,"wifi":true,"port":51292},{"path":"c:/chrome/chrome.exe","chrome":true,"wifi":true}]}"#).unwrap();
        normalize(&mut c);
        assert_eq!(c.apps.len(), 1);
        assert!(c.apps[0].chrome);
        assert_eq!(c.apps[0].port, 51292);
        assert!(c.it_permission_confirmed);
    }
}

#[cfg(test)]
mod shared_tests {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn old_config_remains_separate() {
        let mut a: App =
            serde_json::from_str(r#"{"path":"app.exe","wifi":true,"port":12345}"#).unwrap();
        assert_eq!(a.mode(), ProxyMode::Separate);
        assert!(!serde_json::to_string(&a).unwrap().contains("\"shared\""));
        a.set_mode(ProxyMode::Shared);
        assert_eq!(a.port, 12345);
        let mut a: App = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(a.mode(), ProxyMode::Shared);
        a.set_mode(ProxyMode::Default);
        assert_eq!(a.mode(), ProxyMode::Default);
    }
    #[test]
    fn independent_leases_and_distinct_groups() {
        let mut r = SharedRegistry::<u32, u32>::default();
        let a = r.acquire(1, || Ok::<_, ()>(Arc::new(10))).unwrap();
        let b = r
            .acquire(1, || -> Result<Arc<u32>, ()> {
                panic!("unexpected new listener")
            })
            .unwrap();
        let c = r.acquire(2, || Ok::<_, ()>(Arc::new(20))).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(!Arc::ptr_eq(&a, &c));
        drop(a);
        assert_eq!(*b, 10);
        drop(b);
        r.prune();
        let d = r.acquire(1, || Ok::<_, ()>(Arc::new(30))).unwrap();
        assert_eq!(*d, 30);
    }
}

#[cfg(test)]
mod selftest_config_tests {
    use super::*;
    #[test]
    fn url_is_optional_and_round_trips() {
        let mut a: App = serde_json::from_str(r#"{"path":"app.exe","wifi":true,"port":12345,"shared":true}"#).unwrap();
        assert!(a.selftest_url.is_none());
        assert_eq!(a.mode(), ProxyMode::Shared);
        a.selftest_url = Some("https://example.com/health".into());
        let b: App = serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(b.selftest_url, a.selftest_url);
        assert_eq!(b.port, 12345);
    }
}
