use crate::{
    model::*,
    net::{self, Logger, Proxy},
    probe,
    shell::*,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fs, io,
    mem::{size_of, zeroed},
    path::{Path, PathBuf},
    process::{Child, Command},
    ptr::null,
    sync::{atomic::Ordering::Relaxed, mpsc, Arc, Mutex},
};
use tokio::runtime::Runtime;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::{Shell::*, WindowsAndMessaging::*},
};
const VERSION: &str = env!("CARGO_PKG_VERSION");
const CLASS: &str = "NetworkSwitch1291Window";
const TRAY: u32 = 0x8001;
const CHROME: u32 = 0x8002;
const LAUNCH: u32 = 0x8003;
const UI_REFRESH: u32 = 0x8004;
const PROBE_DONE: u32 = 0x8005;
struct ProbeCompletion { key: String, result: Result<u16, probe::Failure> }
const STATUS_TIMER: usize = 1;
const LEASE_TIMER: usize = 2;
const LIST: usize = 101;
const ADD: usize = 102;
const REMOVE: usize = 103;
const MODE: usize = 104;
const OPEN: usize = 105;
const STARTUP: usize = 106;
const HIDE: usize = 107;
const EXIT: usize = 108;
const PROXY: usize = 109;
const LOG: usize = 110;
const ADD_CHROME: usize = 111;
const SHORTCUT: usize = 113;
const ABOUT_BUTTON: usize = 114;
const LIGHT_BUTTON: usize = 115;
const DARK_BUTTON: usize = 116;
const AUTO_BUTTON: usize = 117;
#[derive(Default)]
struct Session {
    proxy: Option<Arc<Proxy>>,
    child: Option<Child>,
    probe: u64,
    pending: bool,
    probe_status: String,
    child_log: Option<(Logger, String)>,
    manual: bool,
    retire_since: Option<std::time::Instant>,
}
impl Session {
    fn alive(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else { return false; };
        match child.try_wait() {
            Ok(Some(status)) => {
                if let Some((log, label)) = self.child_log.take() {
                    log.log(&format!("[{label}] exit PID={} code={:?} success={}", child.id(), status.code(), status.success()));
                }
                self.child = None;
                false
            }
            _ => true,
        }
    }
    fn busy(&mut self) -> bool {
        self.pending || self.alive()
            || self
                .proxy
                .as_ref()
                .map(|p| p.stats.active.load(Relaxed) > 0)
                .unwrap_or(false)
    }
}
#[derive(Default, Clone, Copy)]
struct Handles {
    window: HWND,
    list: HWND,
    empty: HWND,
    status: HWND,
    ethernet: HWND,
    detail: HWND,
    startup: HWND,
    font: isize,
    font_small: isize,
    font_status: isize,
    font_heading: isize,
    font_title: isize,
    font_bold: isize,
    dpi: i32,
    icon: isize,
    small_icon: isize,
    instance: isize,
    taskbar_msg: u32,
}
struct State {
    cfg: Config,
    config_path: PathBuf,
    log_path: PathBuf,
    log: Logger,
    rt: Option<Runtime>,
    sessions: HashMap<String, Session>,
    shared: SharedRegistry<(String, u32), Proxy>,
    probe_tx: mpsc::Sender<ProbeCompletion>,
    probe_rx: mpsc::Receiver<ProbeCompletion>,
    tray: bool,
    rows_ready: bool,
    last_status: Option<String>,
    last_detail: Option<String>,
    last_startup: Option<bool>,
}
thread_local! {static UI:RefCell<Option<State>>=const { RefCell::new(None) };static H:Cell<Handles>=Cell::new(Handles::default());static ROWS:RefCell<Vec<(String,isize)>>=const { RefCell::new(vec![]) };static STATUS_OK:Cell<(bool,bool)>=const { Cell::new((false,false)) };static DARK:Cell<bool>=const { Cell::new(false) };static THEME:Cell<ThemeMode>=const { Cell::new(ThemeMode::Auto) };static ABOUT:Cell<bool>=const { Cell::new(false) };static STARTED:Cell<bool>=const { Cell::new(false) };static MAIN_CONTROLS:RefCell<Vec<HWND>>=const { RefCell::new(vec![]) };static NAV_CONTROLS:RefCell<Vec<HWND>>=const { RefCell::new(vec![]) };}
fn h() -> Handles {
    H.with(Cell::get)
}
fn msg(s: &str, flags: u32) -> i32 {
    unsafe {
        MessageBoxW(
            h().window,
            wide(s).as_ptr(),
            wide("Network Switch 1291").as_ptr(),
            flags,
        )
    }
}
fn ask(s: &str) -> bool {
    msg(s, 0x24) == 6
}
fn text(w: HWND, s: &str) {
    unsafe {
        SetWindowTextW(w, wide(s).as_ptr());
    }
}
fn choose_proxy_mode(current: ProxyMode) -> Option<ProxyMode> {
    unsafe {
        let menu = CreatePopupMenu();
        if menu == 0 {
            return None;
        }
        for (id, mode) in [
            (1, ProxyMode::Default),
            (2, ProxyMode::Separate),
            (3, ProxyMode::Shared),
        ] {
            AppendMenuW(
                menu,
                if mode == current { 8 } else { 0 },
                id,
                wide(mode.label()).as_ptr(),
            );
        }
        let mut p: POINT = zeroed();
        let id = if GetCursorPos(&mut p) != 0 {
            TrackPopupMenu(menu, 0x100 | 0x80 | 2, p.x, p.y, 0, h().window, null())
        } else {
            0
        };
        DestroyMenu(menu);
        match id {
            1 => Some(ProxyMode::Default),
            2 => Some(ProxyMode::Separate),
            3 => Some(ProxyMode::Shared),
            _ => None,
        }
    }
}
fn selected() -> Option<usize> {
    let i = unsafe { SendMessageW(h().list, 0x188, 0, 0) };
    if i < 0 {
        None
    } else {
        Some(i as usize)
    }
}
fn clear_rows() {
    ROWS.with(|r| {
        for (_, i) in r.borrow_mut().drain(..) {
            if i != 0 {
                unsafe {
                    DestroyIcon(i);
                }
            }
        }
    })
}
fn tray(action: u32) -> bool {
    unsafe {
        let hh = h();
        let mut n: NOTIFYICONDATAW = zeroed();
        n.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
        n.hWnd = hh.window;
        n.uID = 1;
        n.uFlags = 7;
        n.uCallbackMessage = TRAY;
        n.hIcon = hh.small_icon;
        let tip = wide("Network Switch 1291 - nhấn để mở");
        n.szTip[..tip.len()].copy_from_slice(&tip);
        Shell_NotifyIconW(action, &n) != 0
    }
}
fn show() {
    unsafe {
        let window = h().window;
        ShowWindow(window, 9);
        if IsWindowVisible(window) != 0 {
            SetTimer(window, STATUS_TIMER, 2000, None);
            PostMessageW(window, UI_REFRESH, 0, 0);
        }
        SetForegroundWindow(window);
    }
}
impl State {
    fn save(&self) -> bool {
        match save(&self.config_path, &self.cfg) {
            Ok(()) => true,
            Err(e) => {
                msg(&format!("Không lưu được cấu hình: {e}"), 0x10);
                false
            }
        }
    }
    fn status(&mut self) {
        if unsafe { IsWindowVisible(h().window) } == 0 || ABOUT.with(Cell::get) {
            return;
        }
        let adapters = net::adapters();
        let wifi = net::wifi_from(&adapters);
        let ethernet = adapters
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case("Ethernet"));
        let w = wifi
            .as_ref()
            .map(|a| format!("Đã kết nối  ·  {}", a.ip))
            .unwrap_or_else(|_| "Chưa kết nối / không có IPv4".into());
        let e = ethernet
            .map(|a| format!("Đã kết nối  ·  {}", a.ip))
            .unwrap_or("Chưa kết nối".into());
        let status = format!("{w}|{e}");
        if self.last_status.as_ref() != Some(&status) {
            STATUS_OK.with(|c| c.set((wifi.is_ok(), ethernet.is_some())));
            text(h().status, &w);
            text(h().ethernet, &e);
            self.last_status = Some(status);
        }
        let detail=selected().and_then(|i|self.cfg.apps.get(i)).map(|a|{
   let mut s=a.path.clone();
   if a.wifi { s+=if a.selftest_url.is_some(){"\r\nSELFTEST: URL tùy chỉnh"}else{"\r\nSELFTEST: URL mặc định"}; }
   if let Some(v)=self.sessions.get(&key(&a.path)){
    if !v.probe_status.is_empty(){s+=&format!("\r\n{}",v.probe_status);}
    if let Some(p)=&v.proxy{
     if a.mode()==ProxyMode::Shared{
    let count=self.sessions.values().filter(|s|s.proxy.as_ref().is_some_and(|x|Arc::ptr_eq(x,p))).count();
    s+=&format!("\r\n\r\nProxy dùng chung: {} · {} ứng dụng\r\nTổng nhóm: {}  |  TCP OK: {}  |  Lỗi: {}",p.url(),count,p.stats.requests.load(Relaxed),p.stats.ok.load(Relaxed),p.stats.failed.load(Relaxed));
    }else{s+=&format!("\r\n\r\nProxy: {}\r\nTổng request: {}  |  TCP OK: {}  |  Lỗi: {}",p.url(),p.stats.requests.load(Relaxed),p.stats.ok.load(Relaxed),p.stats.failed.load(Relaxed));}return s
    }
   }
   s+"\r\n\r\nChưa mở proxy trong phiên hiện tại."
  }).unwrap_or("Chọn ứng dụng để khởi chạy hoặc thay đổi đường truyền.".into());
        if self.last_detail.as_ref() != Some(&detail) {
            text(h().detail, &detail);
            self.last_detail = Some(detail);
        }
        let startup = startup_on();
        if self.last_startup != Some(startup) {
            STARTED.with(|v| v.set(startup));
            unsafe {
                InvalidateRect(h().startup, null(), 0);
            }
            self.last_startup = Some(startup);
        }
    }
    fn refresh(&mut self, sel: usize) {
        self.rows_ready = true;
        unsafe {
            SendMessageW(h().list, 0x184, 0, 0);
        }
        clear_rows();
        for a in &self.cfg.apps {
            let n = if a.chrome {
                "Google Chrome (profile hiện có)"
            } else {
                name(&a.path)
            };
            let mode = a.mode().label();
            let s = format!("{n}    |    {mode}");
            let mut ico = 0;
            unsafe {
                ExtractIconExW(wide(&a.path).as_ptr(), 0, std::ptr::null_mut(), &mut ico, 1);
            }
            ROWS.with(|r| r.borrow_mut().push((s.clone(), ico)));
            unsafe {
                SendMessageW(h().list, 0x180, 0, wide(&s).as_ptr() as isize);
            }
        }
        if sel < self.cfg.apps.len() {
            unsafe {
                SendMessageW(h().list, 0x186, sel, 0);
            }
        }
        unsafe {
            ShowWindow(
                h().list,
                if ABOUT.with(Cell::get) || self.cfg.apps.is_empty() {
                    0
                } else {
                    5
                },
            );
            ShowWindow(
                h().empty,
                if !ABOUT.with(Cell::get) && self.cfg.apps.is_empty() {
                    5
                } else {
                    0
                },
            );
        }
        self.status();
    }
    fn hide(&mut self) {
        if !self.tray {
            self.tray = tray(0)
        }
        if self.tray {
            unsafe {
                KillTimer(h().window, STATUS_TIMER);
                ShowWindow(h().window, 0);
            }
        } else {
            msg("Không tạo được icon khay hệ thống.", 0x30);
        }
    }
    fn add(&mut self, chrome: bool) {
        let p = if chrome {
            chrome_path().or_else(|| pick_exe(h().window))
        } else {
            pick_exe(h().window)
        };
        let Some(p) = p.and_then(|p| valid_exe(&p)) else {
            return;
        };
        if chrome && !is_chrome(&p) {
            msg("Hãy chọn chrome.exe.", 0x30);
            return;
        }
        if let Some(i) = self.cfg.apps.iter().position(|a| key(&a.path) == key(&p)) {
            self.refresh(i);
            return;
        }
        self.cfg.apps.push(App {
            chrome: is_chrome(&p),
            path: p,
            wifi: true,
            port: 0,
            shared: false,
            selftest_url: None,
        });
        if !self.save() {
            self.cfg.apps.pop();
        }
        self.refresh(self.cfg.apps.len().saturating_sub(1));
    }
    fn ensure_proxy(&mut self, i: usize) -> io::Result<Arc<Proxy>> {
        let a = self.cfg.apps[i].clone();
        let k = key(&a.path);
        if let Some(p) = self.sessions.get(&k).and_then(|v| v.proxy.clone()) {
            p.validate()?;
            return Ok(p);
        }
        let w = net::wifi()?;
        self.log.log(&format!(
            "[{}] selected Wi-Fi name={} index={} IPv4={}",
            name(&a.path),
            w.name,
            w.index,
            w.ip
        ));
        if self.rt.is_none() {
            self.rt = Some(net::runtime()?);
        }
        let rt = self.rt.as_ref().unwrap();
        let p = if a.mode() == ProxyMode::Shared {
            let group = (w.name.to_lowercase(), w.index);
            let logger = self.log.clone();
            self.shared
                .acquire(group, || net::start_shared(rt, w.name.clone(), logger))?
        } else {
            let p = net::start(rt, name(&a.path).into(), w.name, a.port, self.log.clone())?;
            if a.port == 0 {
                self.cfg.apps[i].port = p.port;
                if let Err(e) = save(&self.config_path, &self.cfg) {
                    p.close();
                    self.cfg.apps[i].port = 0;
                    return Err(e);
                }
            }
            p
        };
        p.validate()?;
        self.log.log(&format!(
            "[{}] listener={}; mode={:?}",
            name(&a.path),
            p.url(),
            a.mode()
        ));
        let session = self.sessions.entry(k).or_default();
        session.proxy = Some(p.clone());
        session.retire_since = None;
        unsafe {
            SetTimer(h().window, LEASE_TIMER, 15000, None);
        }
        Ok(p)
    }
    fn reap(&mut self) {
        let now = std::time::Instant::now();
        let cfg = &self.cfg;
        self.sessions.retain(|k, s| {
            let alive = s.alive();
            if s.manual || s.pending {
                return true;
            }
            if alive
                || (cfg.apps.iter().any(|a| key(&a.path) == *k && a.chrome)
                    && !matches!(chrome_running(), Ok(false)))
            {
                s.retire_since = None;
                return true;
            }
            if s.proxy
                .as_ref()
                .is_some_and(|p| p.stats.active.load(Relaxed) > 0)
            {
                s.retire_since = None;
                return true;
            }
            let start = *s.retire_since.get_or_insert(now);
            now.duration_since(start) < std::time::Duration::from_secs(30)
        });
        self.shared.prune();
        if self.sessions.is_empty() {
            unsafe {
                KillTimer(h().window, LEASE_TIMER);
            }
        }
    }
    fn launch(&mut self, i: usize) {
        let Some(a) = self.cfg.apps.get(i).cloned() else { return; };
        let k = key(&a.path);
        if valid_exe(&a.path).is_none() {
            self.log.log(&format!("[{}] launch FAILED invalid EXE path; no PID",name(&a.path)));
            msg("Không tìm thấy file EXE. Hãy thêm lại đường dẫn.",0x30);
            return;
        }
        if self.sessions.get_mut(&k).is_some_and(|s| s.pending || s.alive()) {
            msg("Ứng dụng đang kiểm tra hoặc đã được mở trong phiên này.",0x30);
            return;
        }
        if !a.wifi { self.spawn_app(a, None); return; }
        if let Err(e) = probe::policy(a.chrome) {
            self.log.log(&format!("[{}] SELFTEST phase={} error={}; forced Wi-Fi not available",name(&a.path),e.phase,e.detail));
            self.offer_windows_launch(a, &format!("POLICY: {}",e.detail));
            return;
        }
        if a.chrome {
            if !matches!(chrome_running(),Ok(false)) {
                msg("Chrome vẫn đang chạy hoặc không xác minh được trạng thái. Hãy thoát Chrome rồi mở lại.",0x30);
                return;
            }
        } else if !ask("Hãy đóng HẲN mọi phiên ứng dụng đang chạy, kể cả tiến trình chạy nền. Chỉ lưu lượng hỗ trợ Proxy mới sử dụng Wi-Fi. Tiếp tục?") { return; }
        let raw = a.selftest_url.clone().unwrap_or_else(|| probe::DEFAULT_URL.into());
        if let Err(e) = probe::validate_url(&raw) {
            self.log.log(&format!("[{}] SELFTEST phase={} error={}",name(&a.path),e.phase,e.detail));
            msg(&format!("SELFTEST {}: {}",e.phase,e.detail),0x10);
            return;
        }
        let p = match self.ensure_proxy(i) {
            Ok(v) => v,
            Err(e) => {
                self.log.log(&format!("[{}] SELFTEST phase=ADAPTER_OR_LISTENER error={e}",name(&a.path)));
                msg(&format!("Không mở được Proxy: {e}"),0x10);
                return;
            }
        };
        let session = self.sessions.get_mut(&k).unwrap();
        session.pending = true;
        session.probe_status = "Đang SELFTEST HTTPS (15 giây/lần, tối đa 2 lần)...".into();
        session.retire_since = None;
        session.probe += 1;
        self.last_detail = None;
        self.status();
        let tx = self.probe_tx.clone();
        let log = self.log.clone();
        let label = name(&a.path).to_owned();
        let window = h().window;
        self.rt.as_ref().unwrap().spawn(async move {
            let result = probe::run(p,raw,log,label,a.chrome).await;
            if tx.send(ProbeCompletion{key:k,result}).is_ok() {
                unsafe { PostMessageW(window,PROBE_DONE,0,0); }
            }
        });
    }
    // Explicit one-time standard Windows launch; never changes the saved preference,
    // never forces Wi-Fi or overrides PAC. Default button is No.
    fn offer_windows_launch(&mut self, mut a: App, reason: &str) {
        let label = name(&a.path).to_owned();
        let k = key(&a.path);
        let question = format!("Không thể ép Wi-Fi theo cấu hình hiện tại.\r\n{reason}\r\n\r\nMở ứng dụng bằng mạng mặc định Windows (giữ nguyên Proxy/PAC), chỉ lần này?\r\nKhông đảm bảo sử dụng Wi-Fi. Không thay đổi cấu hình đã lưu.");
        if msg(&question, 0x124) != 6 {
            self.log.log(&format!("[{label}] standard Windows launch declined"));
            return;
        }
        if self.sessions.get_mut(&k).is_some_and(|s| s.pending || s.alive()) { return; }
        a.wifi = false;
        self.log.log(&format!("[{label}] explicit standard Windows launch; saved preference unchanged; no proxy override"));
        self.spawn_app(a,None);
    }
    fn probe_done(&mut self) {
        let mut updated = false;
        while let Ok(done) = self.probe_rx.try_recv() {
            let Some(s) = self.sessions.get_mut(&done.key) else { continue; };
            if !s.pending { continue; }
            updated = true;
            s.pending = false;
            let Some(a) = self.cfg.apps.iter().find(|a| key(&a.path)==done.key).cloned() else { continue; };
            let p = s.proxy.clone();
            let allowed = match done.result {
                Ok(code) => {
                    s.probe_status = format!("Proxy HTTPS OK · HTTP {code} · nghiệp vụ chưa kiểm thử");
                    // Redirect is a transport response only; denied targets stay blocked.
                    probe::launch_allowed(code)
                }
                Err(e) => {
                    s.probe_status = format!("SELFTEST {}: {}",e.phase,e.detail);
                    self.log.log(&format!("[{}] SELFTEST final phase={} error={} launch=BLOCKED",name(&a.path),e.phase,e.detail));
                    false
                }
            };
            let detail = s.probe_status.clone();
            self.last_detail = None;
            if allowed {
                if let Some(p) = p { self.spawn_app(a,Some(p)); }
            } else {
                self.status();
                self.offer_windows_launch(a, &detail);
            }
        }
        if updated { self.status(); }
    }
    fn spawn_app(&mut self, a: App, proxy: Option<Arc<Proxy>>) {
        let k = key(&a.path);
        if self.sessions.get_mut(&k).is_some_and(Session::alive) { return; }
        let label = name(&a.path).to_owned();
        let start = std::time::Instant::now();
        let mut cmd = Command::new(&a.path);
        if let Some(d) = Path::new(&a.path).parent() { cmd.current_dir(d); }
        if let Some(p) = &proxy {
            let check = p.validate().map_err(|e|e.to_string())
                .and_then(|_|probe::policy(a.chrome).map_err(|e|format!("{}: {}",e.phase,e.detail)));
            if let Err(e) = check {
                self.log.log(&format!("[{label}] launch BLOCKED pre-spawn check: {e}"));
                if let Some(s)=self.sessions.get_mut(&k){s.probe_status=format!("Không mở EXE: {e}");}
                self.status();
                self.offer_windows_launch(a, &e);
                return;
            }
            let url = p.url();
            for env in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY"] { cmd.env_remove(env); }
            for env in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY"] { cmd.env(env,&url); }
            cmd.env("NO_PROXY","localhost,127.0.0.1,::1");
            if a.chrome {
                if !matches!(chrome_running(),Ok(false)) {
                    self.log.log(&format!("[{label}] launch BLOCKED Chrome already running"));
                    msg("Chrome đang chạy hoặc không xác minh được trạng thái. Hãy thoát Chrome rồi thử lại.",0x30);
                    return;
                }
                cmd.args(chrome_args(&url));
            }
        }
        match cmd.spawn() {
            Ok(child) => {
                self.log.log(&format!("[{label}] launch PID={} mode_wifi={} chrome={} proxy_env={} chrome_flags={} elapsed_ms={}",child.id(),a.wifi,a.chrome,a.wifi,a.wifi&&a.chrome,start.elapsed().as_millis()));
                let s = self.sessions.entry(k).or_default();
                if proxy.is_none() {
                    s.manual = false;
                    s.probe_status = "Đang chạy bằng mạng mặc định Windows; không ép Wi-Fi".into();
                }
                s.proxy = proxy;
                s.child = Some(child);
                s.child_log = Some((self.log.clone(),label));
                s.retire_since = None;
                unsafe { SetTimer(h().window,LEASE_TIMER,15000,None); }
            }
            Err(e) => {
                self.log.log(&format!("[{label}] launch FAILED kind={:?} os_code={:?} elapsed_ms={} no PID",e.kind(),e.raw_os_error(),start.elapsed().as_millis()));
                if let Some(s)=self.sessions.get_mut(&k){s.probe_status=format!("Không mở EXE: {e}");}
                msg(&format!("Không mở được ứng dụng: {e}"),0x10);
            }
        }
        self.last_detail=None;
        self.status();
    }
    fn manual(&mut self, i: usize) {
        if !self.cfg.apps[i].wifi {
            msg("Chuyển ứng dụng sang chế độ Wi-Fi trước.", 0x30);
            return;
        }
        if let Err(e)=probe::policy(self.cfg.apps[i].chrome) {
            self.log.log(&format!("[{}] manual proxy BLOCKED {}",name(&self.cfg.apps[i].path),e.detail));
            msg(&format!("Không mở Proxy Wi-Fi: {}.\r\nGiữ nguyên Proxy/PAC Windows. Chọn mạng mặc định để mở ứng dụng.",e.detail),0x30);return;
        }
        match self.ensure_proxy(i) {
            Ok(p) => {
                if let Some(s) = self.sessions.get_mut(&key(&self.cfg.apps[i].path)) {
                    s.manual = true;
                    s.retire_since = None;
                }
                msg(&format!("Địa chỉ HTTP/HTTPS Proxy dành cho ứng dụng:\r\n\r\n{}\r\n\r\nChỉ dùng nếu ứng dụng có tùy chọn Proxy và IT cho phép.",p.url()),0x40);
            }
            Err(e) => {
                msg(&e.to_string(), 0x10);
            }
        }
        self.status();
    }
    fn change(&mut self, i: usize, remove: bool) {
        let a = self.cfg.apps[i].clone();
        let k = key(&a.path);
        if self
            .sessions
            .get_mut(&k)
            .map(Session::busy)
            .unwrap_or(false)
        {
            msg("Đóng ứng dụng và các kết nối trước khi thay đổi.", 0x30);
            return;
        }
        let mode = if remove {
            if !ask("Xóa khỏi danh sách? Không xóa file EXE.") {
                return;
            }
            None
        } else {
            let Some(mode) = choose_proxy_mode(a.mode()) else {
                return;
            };
            if a.mode() == mode {
                return;
            }
            if mode==ProxyMode::Shared&&!ask("Chỉ dùng chung proxy cho ứng dụng có cùng quyền truy cập mạng đã được cho phép. Không thay đổi DNS, TLS hay chính sách mạng. Tiếp tục?"){return}
            Some(mode)
        };
        if let Err(e) = backup_before_migration(&self.config_path) {
            msg(&format!("Không sao lưu được cấu hình: {e}"), 0x10);
            return;
        }
        let old = self.cfg.clone();
        if let Some(mode) = mode {
            self.cfg.apps[i].set_mode(mode);
        } else {
            self.cfg.apps.remove(i);
        }
        if !self.save() {
            self.cfg = old;
            return;
        }
        self.sessions.remove(&k);
        self.shared.prune();
        self.refresh(if remove { 0 } else { i });
    }
    fn shortcut(&mut self, i: usize) {
        let a = &self.cfg.apps[i];
        if valid_exe(&a.path).is_none() {
            msg("Không tìm thấy file EXE.", 0x30);
            return;
        }
        let result = (|| -> io::Result<bool> {
            let target = std::env::current_exe()?;
            let dest = desktop()?.join(shortcut_filename(&a.path));
            if dest.exists() && !ask("Cập nhật lối tắt này trên Desktop?") {
                return Ok(false);
            }
            save_link(&dest, &target, &a.path, &shortcut_arg(&a.path))?;
            Ok(true)
        })();
        match result {
            Ok(true) => {
                msg("Đã tạo lối tắt trên Desktop. Lối tắt sử dụng đường truyền đã lưu trong Network Switch. Giữ file Network Switch ở vị trí cố định.",0x40);
            }
            Ok(false) => {}
            Err(e) => {
                msg(&format!("Không tạo được lối tắt: {e}"), 0x10);
            }
        }
    }
    fn report(&self) {
        for s in self.sessions.values() {
            if let Some(p) = &s.proxy {
                p.report();
                self.log.log(&format!("SELFTEST sessions={}", s.probe));
            }
        }
    }
    fn quit(&mut self) {
        if !ask("Thoát sẽ ngắt các Proxy Wi-Fi. Hãy đóng ứng dụng đang sử dụng Proxy trước. Thoát?")
        {
            return;
        }
        self.report();
        for s in self.sessions.values() {
            if let Some(p) = &s.proxy {
                p.close();
            }
        }
        unsafe {
            DestroyWindow(h().window);
        }
    }
    fn menu(&mut self) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu == 0 {
                show();
                return;
            }
            let add = |flags, id, s: &str| {
                AppendMenuW(menu, flags, id, wide(s).as_ptr());
            };
            add(0, 1, "Mở Network Switch");
            add(0x800, 0, "");
            add(1, 0, "Mở ứng dụng");
            for (i, a) in self.cfg.apps.iter().enumerate() {
                let n = if a.chrome {
                    "Google Chrome"
                } else {
                    name(&a.path)
                };
                add(
                    0,
                    1000 + i,
                    &format!("{}  [{}]", n.replace('&', "&&"), a.mode().label()),
                );
            }
            if self.cfg.apps.is_empty() {
                add(1, 0, "Chưa có ứng dụng");
            }
            add(0x800, 0, "");
            add(0, 2, "Thoát Network Switch");
            let mut p: POINT = zeroed();
            if GetCursorPos(&mut p) != 0 {
                SetForegroundWindow(h().window);
                let id = TrackPopupMenu(menu, 0x100 | 0x80 | 2, p.x, p.y, 0, h().window, null())
                    as usize;
                PostMessageW(h().window, 0, 0, 0);
                DestroyMenu(menu);
                match id {
                    1 => {
                        show();
                        self.status()
                    }
                    2 => self.quit(),
                    v if v >= 1000 => self.launch(v - 1000),
                    _ => {}
                }
            } else {
                DestroyMenu(menu);
            }
        }
    }
}
#[repr(C)]
struct Measure {
    kind: u32,
    id: u32,
    item: u32,
    width: u32,
    height: u32,
    data: usize,
}
#[repr(C)]
struct Draw {
    kind: u32,
    id: u32,
    item: u32,
    action: u32,
    state: u32,
    window: isize,
    dc: isize,
    rect: RECT,
    data: usize,
}
#[derive(Clone, Copy)]
struct Palette {
    ink: u32,
    muted: u32,
    blue: u32,
    soft: u32,
    green: u32,
    green_soft: u32,
    orange: u32,
    bg: u32,
    line: u32,
    card: u32,
    red: u32,
    primary: u32,
    primary_ink: u32,
}
const fn rgb(r: u32, g: u32, b: u32) -> u32 {
    r | (g << 8) | (b << 16)
}
const LIGHT: Palette = Palette {
    ink: rgb(19, 36, 59),
    muted: rgb(65, 82, 104),
    blue: rgb(29, 93, 199),
    soft: rgb(233, 242, 255),
    green: rgb(17, 116, 72),
    green_soft: rgb(230, 245, 237),
    orange: rgb(161, 92, 18),
    bg: rgb(239, 243, 248),
    line: rgb(220, 229, 239),
    card: rgb(255, 255, 255),
    red: rgb(180, 35, 55),
    primary: rgb(32, 93, 195),
    primary_ink: rgb(255, 255, 255),
};
const NIGHT: Palette = Palette {
    ink: rgb(224, 231, 240),
    muted: rgb(184, 198, 214),
    blue: rgb(140, 185, 255),
    soft: rgb(41, 61, 88),
    green: rgb(131, 214, 170),
    green_soft: rgb(37, 68, 55),
    orange: rgb(242, 193, 125),
    bg: rgb(20, 27, 37),
    line: rgb(54, 70, 89),
    card: rgb(30, 41, 55),
    red: rgb(255, 155, 167),
    primary: rgb(52, 93, 155),
    primary_ink: rgb(243, 246, 251),
};
fn palette() -> Palette {
    if DARK.with(Cell::get) {
        NIGHT
    } else {
        LIGHT
    }
}
#[repr(C)]
struct LocalClock {
    year: u16,
    month: u16,
    weekday: u16,
    day: u16,
    hour: u16,
    minute: u16,
    second: u16,
    millis: u16,
}
#[link(name = "kernel32")]
extern "system" {
    fn GetLocalTime(clock: *mut LocalClock);
}
fn local_hour() -> u16 {
    unsafe {
        let mut c: LocalClock = zeroed();
        GetLocalTime(&mut c);
        c.hour
    }
}
fn repaint() {
    unsafe {
        InvalidateRect(h().window, null(), 0);
        MAIN_CONTROLS.with(|v| {
            for &w in v.borrow().iter() {
                InvalidateRect(w, null(), 1);
            }
        });
        NAV_CONTROLS.with(|v| {
            for &w in v.borrow().iter() {
                InvalidateRect(w, null(), 1);
            }
        });
    }
}
fn apply_theme(mode: ThemeMode) {
    let old = THEME.with(|v| v.replace(mode));
    let dark = mode.is_dark(local_hour());
    let changed = DARK.with(|v| v.replace(dark)) != dark;
    if changed || old != mode {
        repaint();
    }
}
fn switch_page(s: &mut State) {
    let about = ABOUT.with(|v| {
        let a = !v.get();
        v.set(a);
        a
    });
    MAIN_CONTROLS.with(|v| {
        for &w in v.borrow().iter() {
            unsafe {
                ShowWindow(w, if about { 0 } else { 5 });
            }
        }
    });
    unsafe {
        let b = GetDlgItem(h().window, ABOUT_BUTTON as i32);
        text(b, if about { "Quay lại" } else { "Thông tin" });
        if !about {
            ShowWindow(h().list, if s.cfg.apps.is_empty() { 0 } else { 5 });
            ShowWindow(h().empty, if s.cfg.apps.is_empty() { 5 } else { 0 });
        }
    }
    if !about {
        if s.rows_ready {
            s.status()
        } else {
            s.refresh(0)
        }
    }
    repaint();
}
const CLIENT_W: i32 = 960;
const CLIENT_H: i32 = 650;
fn scale(n: i32) -> i32 {
    (n * h().dpi.max(1) + 48) / 96
}
// All UI labels are drawn at the actual layout scale using native Segoe UI glyphs.
// No pre-rendered background text or scaled bitmaps are used.
fn rect(x: i32, y: i32, w: i32, hh: i32) -> RECT {
    RECT {
        left: scale(x),
        top: scale(y),
        right: scale(x + w),
        bottom: scale(y + hh),
    }
}
unsafe fn fill(dc: isize, rect: &RECT, color: u32) {
    let brush = GetStockObject(18);
    SetDCBrushColor(dc, color);
    FillRect(dc, rect, brush);
}
unsafe fn rounded(dc: isize, r: &RECT, bg: u32, border: u32, radius: i32) {
    let ob = SelectObject(dc, GetStockObject(18));
    let op = SelectObject(dc, GetStockObject(19));
    SetDCBrushColor(dc, bg);
    SetDCPenColor(dc, border);
    RoundRect(
        dc,
        r.left,
        r.top,
        r.right,
        r.bottom,
        scale(radius),
        scale(radius),
    );
    SelectObject(dc, op);
    SelectObject(dc, ob);
}
// Native layout helper keeps the four coordinates explicit at its call sites.
#[expect(clippy::too_many_arguments)]
unsafe fn label(dc: isize, s: &str, x: i32, y: i32, w: i32, hh: i32, color: u32, font: isize) {
    draw_label(dc, s, rect(x, y, w, hh), color, font, false);
}
unsafe fn paragraph(
    dc: isize,
    s: &str,
    r: &mut RECT,
    color: u32,
    font: isize,
    measure: bool,
) -> i32 {
    let old = SelectObject(dc, font);
    let tc = SetTextColor(dc, color);
    let bk = SetBkMode(dc, 1);
    let mut w = wide(s);
    let n = DrawTextW(
        dc,
        w.as_mut_ptr(),
        -1,
        r,
        0x10 | 0x800 | if measure { 0x400 } else { 0 },
    );
    SetBkMode(dc, bk);
    SetTextColor(dc, tc);
    SelectObject(dc, old);
    n
}
unsafe fn network_symbol(dc: isize, x: i32, y: i32, wifi: bool, color: u32) {
    let pen = CreatePen(0, scale(2).max(1), color);
    if pen == 0 {
        return;
    }
    let old = SelectObject(dc, pen);
    let stroke = |points: &[(i32, i32)]| {
        let pts: Vec<POINT> = points
            .iter()
            .map(|&(a, b)| POINT {
                x: scale(x + a),
                y: scale(y + b),
            })
            .collect();
        Polyline(dc, pts.as_ptr(), pts.len() as i32);
    };
    if wifi {
        stroke(&[(2, 9), (6, 5), (11, 3), (17, 3), (22, 5), (26, 9)]);
        stroke(&[(6, 13), (10, 10), (14, 9), (18, 10), (22, 13)]);
        stroke(&[(10, 17), (14, 15), (18, 17)]);
        stroke(&[(13, 21), (15, 21)]);
    } else {
        stroke(&[(7, 4), (21, 4), (21, 16), (7, 16), (7, 4)]);
        stroke(&[(14, 16), (14, 23)]);
    }
    SelectObject(dc, old);
    DeleteObject(pen);
}
unsafe fn paint_background(window: HWND) {
    let mut ps: PAINTSTRUCT = zeroed();
    let dc = BeginPaint(window, &mut ps);
    if dc == 0 {
        return;
    }
    let mut client: RECT = zeroed();
    GetClientRect(window, &mut client);
    let p = palette();
    let hh = h();
    fill(dc, &client, p.bg);
    DrawIconEx(
        dc,
        scale(28),
        scale(22),
        hh.icon,
        scale(42),
        scale(42),
        0,
        0,
        3,
    );
    label(
        dc,
        "Network Switch 1291",
        86,
        12,
        455,
        38,
        p.ink,
        hh.font_title,
    );
    label(
        dc,
        "Quản lý đường truyền theo ứng dụng",
        86,
        51,
        455,
        22,
        p.muted,
        hh.font_small,
    );
    if ABOUT.with(Cell::get) {
        rounded(dc, &rect(26, 88, 908, 514), p.card, p.line, 19);
        label(
            dc,
            "Thông tin phần mềm",
            44,
            98,
            870,
            33,
            p.ink,
            hh.font_heading,
        );
        label(
            dc,
            "Phi thương mại  ·  Miễn phí  ·  Công khai mã nguồn",
            44,
            132,
            870,
            23,
            p.blue,
            hh.font_bold,
        );
        let sections: Vec<_> = include_str!("../SOFTWARE_INFORMATION.txt")
            .trim()
            .split("\n\n")
            .filter_map(|s| s.split_once('\n'))
            .collect();
        let mut y = scale(160);
        let bottom = scale(591);
        let mut heights = Vec::with_capacity(sections.len());
        for (_, body) in &sections {
            let mut r = RECT {
                left: scale(44),
                top: 0,
                right: scale(914),
                bottom: 0,
            };
            heights.push(paragraph(dc, body, &mut r, p.ink, hh.font_small, true));
        }
        let needed: i32 = heights.iter().sum::<i32>() + sections.len() as i32 * scale(24);
        let gap = ((bottom - y - needed) / sections.len().max(1) as i32).clamp(0, scale(9));
        for ((title, body), height) in sections.iter().zip(heights) {
            draw_label(
                dc,
                title,
                RECT {
                    left: scale(44),
                    top: y,
                    right: scale(914),
                    bottom: y + scale(22),
                },
                p.ink,
                hh.font_bold,
                false,
            );
            y += scale(24);
            let mut r = RECT {
                left: scale(44),
                top: y,
                right: scale(914),
                bottom: y + height,
            };
            paragraph(dc, body, &mut r, p.ink, hh.font_small, false);
            y += height + gap;
        }
    } else {
        for x in [26, 490] {
            rounded(dc, &rect(x, 90, 444, 80), p.card, p.line, 19);
            rounded(dc, &rect(x + 15, 105, 44, 44), p.soft, p.soft, 12);
        }
        // Crisp vector-like network symbols (no bitmap font assets).
        network_symbol(dc, 49, 115, true, p.blue);
        network_symbol(dc, 513, 115, false, p.blue);
        label(dc, "WI-FI", 97, 97, 350, 21, p.muted, hh.font_bold);
        label(dc, "ETHERNET", 561, 97, 350, 21, p.muted, hh.font_bold);
        label(
            dc,
            "Đường truyền dành cho proxy",
            97,
            143,
            350,
            18,
            p.muted,
            hh.font_small,
        );
        label(
            dc,
            "Mạng dây · theo Windows",
            561,
            143,
            350,
            18,
            p.muted,
            hh.font_small,
        );
        rounded(dc, &rect(26, 185, 535, 322), p.card, p.line, 19);
        rounded(dc, &rect(576, 185, 358, 322), p.card, p.line, 19);
        label(dc, "Ứng dụng", 44, 196, 260, 33, p.ink, hh.font_heading);
        label(
            dc,
            "Nhấn đúp để mở ứng dụng",
            44,
            232,
            265,
            22,
            p.muted,
            hh.font_small,
        );
        rounded(dc, &rect(43, 256, 499, 28), p.bg, p.bg, 8);
        label(dc, "TÊN ỨNG DỤNG", 57, 256, 300, 28, p.muted, hh.font_bold);
        label(dc, "ĐƯỜNG TRUYỀN", 388, 256, 151, 28, p.muted, hh.font_bold);
        label(
            dc,
            "Chi tiết ứng dụng",
            594,
            196,
            324,
            33,
            p.ink,
            hh.font_heading,
        );
        label(
            dc,
            "Đường dẫn và trạng thái phiên proxy",
            594,
            232,
            324,
            22,
            p.muted,
            hh.font_small,
        );
        fill(dc, &rect(594, 352, 324, 1), p.line);
        rounded(dc, &rect(26, 520, 908, 85), p.card, p.line, 19);
        label(dc, "Hệ thống", 44, 529, 275, 27, p.ink, hh.font_heading);
        label(
            dc,
            "Chạy nền và khởi động tự động",
            44,
            557,
            275,
            24,
            p.muted,
            hh.font_small,
        );
    }
    label(
        dc,
        "Wi-Fi chỉ áp dụng với ứng dụng hỗ trợ proxy. Không thay đổi mạng hệ thống.",
        26,
        608,
        906,
        19,
        p.muted,
        hh.font_small,
    );
    label(
        dc,
        "Phát triển hệ thống bởi tamnv2 - Pick Pack 1291",
        26,
        628,
        700,
        19,
        p.ink,
        hh.font_bold,
    );
    label(
        dc,
        &format!("Rust · v{VERSION}"),
        817,
        628,
        117,
        19,
        p.muted,
        hh.font_small,
    );
    EndPaint(window, &ps);
}
unsafe fn draw_label(dc: isize, s: &str, mut rect: RECT, color: u32, font: isize, center: bool) {
    let old = SelectObject(dc, font);
    let tc = SetTextColor(dc, color);
    let bk = SetBkMode(dc, 1);
    let mut w = wide(s);
    DrawTextW(
        dc,
        w.as_mut_ptr(),
        -1,
        &mut rect,
        0x20 | 4 | 0x800 | 0x8000 | if center { 1 } else { 0 },
    );
    SetBkMode(dc, bk);
    SetTextColor(dc, tc);
    SelectObject(dc, old);
}
unsafe fn draw(d: &Draw) {
    let p = palette();
    let sel = d.state & 1 != 0;
    fill(d.dc, &d.rect, if sel { p.soft } else { p.card });
    if sel {
        fill(
            d.dc,
            &RECT {
                left: d.rect.left,
                top: d.rect.top,
                right: d.rect.left + scale(4),
                bottom: d.rect.bottom,
            },
            p.blue,
        );
    }
    ROWS.with(|r| {
        if let Some((s, ico)) = r.borrow().get(d.item as usize) {
            let (name, mode) = s.rsplit_once("    |    ").unwrap_or((s.as_str(), ""));
            let icon = if *ico == 0 { h().small_icon } else { *ico };
            let sz = scale(24);
            DrawIconEx(
                d.dc,
                d.rect.left + scale(14),
                d.rect.top + (d.rect.bottom - d.rect.top - sz) / 2,
                icon,
                sz,
                sz,
                0,
                0,
                3,
            );
            let chip = RECT {
                left: d.rect.right - scale(155),
                top: d.rect.top + scale(11),
                right: d.rect.right - scale(12),
                bottom: d.rect.bottom - scale(12),
            };
            draw_label(
                d.dc,
                name,
                RECT {
                    left: d.rect.left + scale(49),
                    top: d.rect.top,
                    right: chip.left - scale(8),
                    bottom: d.rect.bottom,
                },
                p.ink,
                h().font,
                false,
            );
            fill(
                d.dc,
                &chip,
                if mode == "Wi-Fi" { p.green_soft } else { p.bg },
            );
            draw_label(
                d.dc,
                mode,
                chip,
                if mode == "Wi-Fi" { p.green } else { p.muted },
                h().font_small,
                true,
            );
        }
    });
    fill(
        d.dc,
        &RECT {
            left: d.rect.left,
            top: d.rect.bottom - 1,
            right: d.rect.right,
            bottom: d.rect.bottom,
        },
        p.line,
    );
    if d.state & 0x10 != 0 && d.state & 0x200 == 0 && !sel {
        let r = RECT {
            left: d.rect.left + scale(3),
            top: d.rect.top + scale(3),
            right: d.rect.left + scale(5),
            bottom: d.rect.bottom - scale(3),
        };
        fill(d.dc, &r, p.blue);
    }
}
unsafe fn draw_button(d: &Draw) -> bool {
    let id = d.id as usize;
    let p = palette();
    let mode = THEME.with(Cell::get);
    let focused = d.state & 0x10 != 0 && d.state & 0x200 == 0;
    let label = match id {
        ADD => "Thêm EXE",
        ADD_CHROME => "Thêm Chrome",
        OPEN => "Mở ứng dụng",
        MODE => "Đổi đường truyền",
        PROXY => "Địa chỉ proxy",
        SHORTCUT => "Tạo lối tắt",
        REMOVE => "Xóa ứng dụng",
        LOG => "Mở log",
        HIDE => "Ẩn xuống khay",
        EXIT => "Thoát",
        ABOUT_BUTTON => {
            if ABOUT.with(Cell::get) {
                "Quay lại"
            } else {
                "Thông tin"
            }
        }
        LIGHT_BUTTON => "Sáng",
        DARK_BUTTON => "Tối",
        AUTO_BUTTON => "Tự động",
        STARTUP => "Tự khởi động cùng Windows",
        _ => return false,
    };
    if id == STARTUP {
        fill(d.dc, &d.rect, p.card);
        let r = RECT {
            left: d.rect.left,
            top: d.rect.top + scale(9),
            right: d.rect.left + scale(18),
            bottom: d.rect.top + scale(27),
        };
        let on = STARTED.with(Cell::get);
        fill(d.dc, &r, if on { p.primary } else { p.line });
        if focused {
            let rr = RECT {
                left: r.left,
                top: r.bottom + scale(2),
                right: r.right,
                bottom: r.bottom + scale(4),
            };
            fill(d.dc, &rr, p.blue);
        }
        if on {
            draw_label(d.dc, "✓", r, p.primary_ink, h().font, true);
        }
        draw_label(
            d.dc,
            label,
            RECT {
                left: r.right + scale(7),
                ..d.rect
            },
            p.ink,
            h().font_small,
            false,
        );
    } else {
        let selected = matches!(
            (id, mode),
            (LIGHT_BUTTON, ThemeMode::Light)
                | (DARK_BUTTON, ThemeMode::Dark)
                | (AUTO_BUTTON, ThemeMode::Auto)
        );
        let primary = id == OPEN;
        let pressed = d.state & 1 != 0;
        let bg = if primary {
            p.primary
        } else if selected || pressed {
            p.soft
        } else {
            p.card
        };
        let fg = if primary {
            p.primary_ink
        } else if id == REMOVE || id == EXIT {
            p.red
        } else if selected {
            p.blue
        } else {
            p.ink
        };
        fill(
            d.dc,
            &d.rect,
            if id >= ABOUT_BUTTON { p.bg } else { p.card },
        );
        let brush = GetStockObject(18);
        let pen = GetStockObject(19);
        let ob = SelectObject(d.dc, brush);
        let op = SelectObject(d.dc, pen);
        SetDCBrushColor(d.dc, bg);
        SetDCPenColor(d.dc, if selected || focused { p.blue } else { p.line });
        RoundRect(
            d.dc,
            d.rect.left,
            d.rect.top,
            d.rect.right,
            d.rect.bottom,
            scale(13),
            scale(13),
        );
        SelectObject(d.dc, op);
        SelectObject(d.dc, ob);
        draw_label(d.dc, label, d.rect, fg, h().font, true);
    }
    true
}
unsafe fn ui_font(px: i32, weight: i32) -> isize {
    CreateFontW(
        -scale(px),
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        1,
        0,
        0,
        5,
        0,
        wide("Segoe UI").as_ptr(),
    )
}
unsafe extern "system" fn wnd(window: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if m == 0x14 {
        return 1;
    }
    if m == 0x0f {
        paint_background(window);
        return 0;
    }
    if m == 0x138 || m == 0x135 || m == 0x134 {
        let hh = h();
        let p = palette();
        let (wi, et) = STATUS_OK.with(Cell::get);
        let color = if l == hh.status {
            if wi {
                p.green
            } else {
                p.orange
            }
        } else if l == hh.ethernet {
            if et {
                p.green
            } else {
                p.orange
            }
        } else {
            p.ink
        };
        SetTextColor(w as isize, color);
        SetBkColor(w as isize, p.card);
        SetBkMode(w as isize, if m == 0x134 { 2 } else { 1 });
        SetDCBrushColor(w as isize, p.card);
        return GetStockObject(18);
    }
    if m == 0x2c && w == LIST && l != 0 {
        (*(l as *mut Measure)).height = scale(49) as u32;
        return 1;
    }
    if m == 0x2b && l != 0 {
        let d = &*(l as *const Draw);
        if w == LIST {
            draw(d);
            return 1;
        }
        if draw_button(d) {
            return 1;
        }
    }
    if m == 0x18 {
        if w != 0 {
            SetTimer(window, STATUS_TIMER, 2000, None);
            PostMessageW(window, UI_REFRESH, 0, 0);
        } else {
            KillTimer(window, STATUS_TIMER);
        }
    }
    if m == 2 {
        KillTimer(window, STATUS_TIMER);
        KillTimer(window, LEASE_TIMER);
        clear_rows();
        tray(2);
        PostQuitMessage(0);
        return 0;
    }
    let handled = UI.with(|u| {
        let Ok(mut u) = u.try_borrow_mut() else {
            return matches!(
                m,
                0x111 | 0x113 | 0x10 | TRAY | CHROME | LAUNCH | UI_REFRESH | PROBE_DONE
            );
        };
        let Some(s) = u.as_mut() else { return false };
        match m {
            0x111 => {
                let id = w & 0xffff;
                let i = selected().filter(|i| *i < s.cfg.apps.len());
                match id {
                    ABOUT_BUTTON => switch_page(s),
                    LIGHT_BUTTON | DARK_BUTTON | AUTO_BUTTON => {
                        let old = s.cfg.theme;
                        s.cfg.theme = match id {
                            LIGHT_BUTTON => ThemeMode::Light,
                            DARK_BUTTON => ThemeMode::Dark,
                            _ => ThemeMode::Auto,
                        };
                        if s.cfg.theme != old {
                            if s.save() {
                                apply_theme(s.cfg.theme)
                            } else {
                                s.cfg.theme = old;
                            }
                        }
                    }
                    LIST => {
                        s.status();
                        if w >> 16 == 2 {
                            if let Some(i) = i {
                                s.launch(i);
                            }
                        }
                    }
                    ADD => s.add(false),
                    ADD_CHROME => s.add(true),
                    STARTUP => {
                        s.last_startup = None;
                        if let Err(e) = set_startup(!startup_on()) {
                            msg(&format!("Không đổi được tự khởi động: {e}"), 0x10);
                        }
                        s.status();
                    }
                    HIDE => s.hide(),
                    EXIT => s.quit(),
                    LOG => {
                        s.report();
                        ShellExecuteW(
                            window,
                            wide("open").as_ptr(),
                            wide(&s.log_path.to_string_lossy()).as_ptr(),
                            null(),
                            null(),
                            1,
                        );
                    }
                    _ => {
                        if let Some(i) = i {
                            match id {
                                OPEN => s.launch(i),
                                MODE => s.change(i, false),
                                REMOVE => s.change(i, true),
                                PROXY => s.manual(i),
                                SHORTCUT => s.shortcut(i),
                                _ => {}
                            }
                        } else {
                            msg("Hãy chọn ứng dụng.", 0x30);
                        }
                    }
                }
                true
            }
            0x113 => {
                if w == LEASE_TIMER {
                    // Recover a queued completion if the Win32 message arrived inside a modal dialog.
                    // Reuse the existing lease timer; no extra polling timer.
                    if s.sessions.values().any(|session| session.pending) { s.probe_done(); }
                    s.reap();
                }
                if w == STATUS_TIMER && IsWindowVisible(window) != 0 {
                    apply_theme(s.cfg.theme);
                    if !ABOUT.with(Cell::get) {
                        if s.rows_ready {
                            s.status()
                        } else {
                            s.refresh(0)
                        }
                    }
                }
                true
            }
            PROBE_DONE => { s.probe_done(); true }
            UI_REFRESH => {
                if IsWindowVisible(window) != 0 {
                    apply_theme(s.cfg.theme);
                    if !ABOUT.with(Cell::get) {
                        if s.rows_ready {
                            s.status()
                        } else {
                            s.refresh(0)
                        }
                    }
                }
                true
            }
            0x10 => {
                s.hide();
                true
            }
            TRAY => {
                if l == 0x205 {
                    s.menu()
                } else if l == 0x202 || l == 0x203 {
                    show();
                    s.status()
                }
                true
            }
            CHROME => {
                if let Some(i) = s.cfg.apps.iter().position(|a| a.chrome && a.wifi) {
                    s.refresh(i);
                    s.launch(i)
                } else {
                    msg("Hãy thêm Chrome và chọn Wi-Fi trước.", 0x30);
                }
                true
            }
            LAUNCH => {
                if let Some(i) = s
                    .cfg
                    .apps
                    .iter()
                    .position(|a| shortcut_id(&a.path) == w as u64)
                {
                    s.launch(i)
                } else {
                    msg(
                        "Ứng dụng không còn trong danh sách. Hãy thêm lại và tạo lối tắt mới.",
                        0x30,
                    );
                }
                true
            }
            _ if m != 0 && m == h().taskbar_msg => {
                s.tray = tray(0);
                if !s.tray {
                    show()
                }
                true
            }
            _ => false,
        }
    });
    if handled {
        0
    } else {
        DefWindowProcW(window, m, w, l)
    }
}
// Mirrors the native CreateWindowExW geometry and control ID.
#[expect(clippy::too_many_arguments)]
fn control(c: &str, s: &str, style: u32, x: i32, y: i32, w: i32, hh: i32, id: usize) -> HWND {
    unsafe {
        let h = h();
        let v = CreateWindowExW(
            0,
            wide(c).as_ptr(),
            wide(s).as_ptr(),
            style | 0x50000000,
            scale(x),
            scale(y),
            scale(w),
            scale(hh),
            h.window,
            id as isize,
            h.instance,
            null(),
        );
        SendMessageW(v, 0x30, h.font as usize, 1);
        if id >= ABOUT_BUTTON {
            NAV_CONTROLS.with(|x| x.borrow_mut().push(v));
        } else {
            MAIN_CONTROLS.with(|x| x.borrow_mut().push(v));
        }
        v
    }
}
fn controls() {
    let status = control("STATIC", "", 0x80, 97, 119, 350, 25, 0);
    let ethernet = control("STATIC", "", 0x80, 561, 119, 350, 25, 0);
    let list = control(
        "LISTBOX",
        "",
        0x00200000 | 1 | 0x10000 | 0x0010 | 0x0040 | 0x0100,
        42,
        284,
        500,
        196,
        LIST,
    );
    let empty = control(
        "STATIC",
        "Chưa có ứng dụng.\r\nChọn Thêm EXE hoặc Thêm Chrome để bắt đầu.",
        1 | 0x80,
        42,
        346,
        500,
        55,
        0,
    );
    unsafe {
        ShowWindow(empty, 0);
    }
    let detail = control("STATIC", "", 0x80, 594, 255, 324, 94, 0);
    control("BUTTON", "Thêm EXE", 0x10000 | 0xb, 320, 202, 103, 32, 102);
    control(
        "BUTTON",
        "Thêm Chrome",
        0x10000 | 0xb,
        431,
        202,
        111,
        32,
        111,
    );
    control(
        "BUTTON",
        "Mở ứng dụng",
        0x10000 | 0xb,
        594,
        366,
        324,
        38,
        105,
    );
    control(
        "BUTTON",
        "Đổi đường truyền",
        0x10000 | 0xb,
        594,
        412,
        158,
        34,
        104,
    );
    control(
        "BUTTON",
        "Địa chỉ proxy",
        0x10000 | 0xb,
        760,
        412,
        158,
        34,
        109,
    );
    control(
        "BUTTON",
        "Tạo lối tắt",
        0x10000 | 0xb,
        594,
        454,
        158,
        34,
        113,
    );
    control(
        "BUTTON",
        "Xóa ứng dụng",
        0x10000 | 0xb,
        760,
        454,
        158,
        34,
        103,
    );
    control("BUTTON", "Mở log", 0x10000 | 0xb, 587, 544, 105, 36, 110);
    control(
        "BUTTON",
        "Ẩn xuống khay",
        0x10000 | 0xb,
        700,
        544,
        133,
        36,
        107,
    );
    control("BUTTON", "Thoát", 0x10000 | 0xb, 841, 544, 77, 36, 108);
    let startup = control(
        "BUTTON",
        "Tự khởi động cùng Windows",
        0xb | 0x10000,
        328,
        545,
        245,
        34,
        STARTUP,
    );
    control(
        "BUTTON",
        "Sáng",
        0xb | 0x10000,
        555,
        25,
        70,
        34,
        LIGHT_BUTTON,
    );
    control("BUTTON", "Tối", 0xb | 0x10000, 630, 25, 65, 34, DARK_BUTTON);
    control(
        "BUTTON",
        "Tự động",
        0xb | 0x10000,
        700,
        25,
        101,
        34,
        AUTO_BUTTON,
    );
    control(
        "BUTTON",
        "Thông tin",
        0xb | 0x10000,
        806,
        25,
        130,
        34,
        ABOUT_BUTTON,
    );
    unsafe {
        SendMessageW(status, 0x30, h().font_status as usize, 1);
        SendMessageW(ethernet, 0x30, h().font_status as usize, 1);
        SendMessageW(detail, 0x30, h().font_small as usize, 1);
        SendMessageW(startup, 0x30, h().font_small as usize, 1);
    }
    H.with(|v| {
        let mut h = v.get();
        h.status = status;
        h.ethernet = ethernet;
        h.list = list;
        h.empty = empty;
        h.detail = detail;
        h.startup = startup;
        v.set(h)
    });
}
struct Handle(isize);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub fn run() {
    unsafe {
        SetProcessDPIAware();
        let args: Vec<_> = std::env::args().skip(1).collect();
        let shortcut = parse_shortcut(&args);
        let chrome = args.iter().any(|v| v == "--chrome-wifi");
        let tray_only = args.iter().any(|v| v == "--tray");
        let mutex = CreateMutexW(null(), 0, wide(r"Local\NetworkSwitch1291").as_ptr());
        let last = GetLastError();
        if mutex == 0 {
            msg("Không tạo được phiên ứng dụng.", 0x10);
            return;
        }
        let _mutex = Handle(mutex);
        if last == 183 {
            let window = FindWindowW(wide(CLASS).as_ptr(), null());
            if window != 0 {
                if let Some(id) = shortcut {
                    PostMessageW(window, LAUNCH, id as usize, 0);
                } else if chrome {
                    PostMessageW(window, CHROME, 0, 0);
                } else if !tray_only {
                    ShowWindow(window, 9);
                    SetForegroundWindow(window);
                }
            } else if !tray_only {
                msg("Network Switch đang khởi động. Hãy thử lại.", 0x30);
            }
            return;
        }
        let Some(base) =
            std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("NetworkSwitch1291"))
        else {
            msg("Không tìm thấy LOCALAPPDATA.", 0x10);
            return;
        };
        if let Err(e) = fs::create_dir_all(&base) {
            msg(&e.to_string(), 0x10);
            return;
        }
        let cp = base.join("config.json");
        let lp = base.join("network.log");
        let mut cfg = match load(&cp) {
            Ok(v) => v,
            Err(e) => {
                msg(
                    &format!("Cấu hình lỗi; không ghi đè. Kiểm tra {}: {e}", cp.display()),
                    0x10,
                );
                return;
            }
        };
        let before = serde_json::to_vec(&cfg).unwrap_or_default();
        normalize(&mut cfg);
        if !cfg.it_permission_confirmed {
            if !ask("Chỉ sử dụng khi IT cho phép dùng Wi-Fi riêng và Proxy cục bộ trên máy công ty. Không sử dụng để vượt chính sách quản trị. Anh xác nhận đã được phép?"){return}
            cfg.it_permission_confirmed = true;
            if let Some(p) = chrome_path() {
                if !cfg.apps.iter().any(|a| key(&a.path) == key(&p)) {
                    cfg.apps.push(App {
                        path: p,
                        chrome: true,
                        wifi: true,
                        port: 0,
                        shared: false,
            selftest_url: None,
                    });
                }
            }
        }
        if serde_json::to_vec(&cfg).unwrap_or_default() != before {
            if let Err(e) = backup_before_migration(&cp) {
                msg(
                    &format!("Không sao lưu được cấu hình; dừng migration: {e}"),
                    0x10,
                );
                return;
            }
            if let Err(e) = save(&cp, &cfg) {
                msg(&e.to_string(), 0x10);
                return;
            }
        }
        if fs::metadata(&lp)
            .map(|m| m.len() > 2 * 1024 * 1024)
            .unwrap_or(false)
        {
            let old = base.join("network.log.old");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&lp, old);
        }
        let log = Logger(Arc::new(Mutex::new(lp.clone())));
        log.log(&format!(
            "Version {VERSION} Rust; no system network settings modified"
        ));
        THEME.with(|v| v.set(cfg.theme));
        DARK.with(|v| v.set(cfg.theme.is_dark(local_hour())));
        let (probe_tx, probe_rx) = mpsc::channel();
        UI.with(|u| {
            *u.borrow_mut() = Some(State {
                cfg,
                config_path: cp,
                log_path: lp,
                log,
                rt: None,
                sessions: HashMap::new(),
                shared: SharedRegistry::default(),
                probe_tx,
                probe_rx,
                tray: false,
                rows_ready: false,
                last_status: None,
                last_detail: None,
                last_startup: None,
            })
        });
        let instance = GetModuleHandleW(null());
        let icon = LoadImageW(
            instance,
            std::ptr::without_provenance::<u16>(1),
            1,
            32,
            32,
            0,
        );
        let small_icon = LoadImageW(
            instance,
            std::ptr::without_provenance::<u16>(1),
            1,
            16,
            16,
            0,
        );
        if icon == 0 || small_icon == 0 {
            msg("Không nạp được icon Network Switch từ resource EXE.", 0x10);
            return;
        }
        let dc = GetDC(0);
        let requested = if dc != 0 {
            let dpi = GetDeviceCaps(dc, 88);
            ReleaseDC(0, dc);
            dpi.max(96)
        } else {
            96
        };
        let mut work: RECT = zeroed();
        let have_work = SystemParametersInfoW(0x30, 0, (&mut work as *mut RECT).cast(), 0) != 0;
        let available_w = if have_work {
            work.right - work.left
        } else {
            GetSystemMetrics(0)
        };
        let available_h = if have_work {
            work.bottom - work.top
        } else {
            GetSystemMetrics(1) - 40
        };
        let style = 0x00CA0000 | 0x02000000;
        let mut frame: RECT = zeroed();
        AdjustWindowRectEx(&mut frame, style, 0, 0);
        let extra_w = frame.right - frame.left;
        let extra_h = frame.bottom - frame.top;
        let dpi = requested
            .min((available_w - extra_w - 16) * 96 / CLIENT_W)
            .min((available_h - extra_h - 16) * 96 / CLIENT_H)
            .max(48);
        H.with(|v| {
            v.set(Handles {
                instance,
                icon,
                small_icon,
                dpi,
                taskbar_msg: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
                ..Default::default()
            })
        });
        let (font, font_small, font_status, font_heading, font_title, font_bold) = (
            ui_font(14, 400),
            ui_font(13, 400),
            ui_font(16, 600),
            ui_font(21, 700),
            ui_font(27, 700),
            ui_font(14, 600),
        );
        H.with(|v| {
            let mut h = v.get();
            h.font = if font == 0 { GetStockObject(17) } else { font };
            h.font_small = if font_small == 0 { h.font } else { font_small };
            h.font_status = if font_status == 0 {
                h.font
            } else {
                font_status
            };
            h.font_heading = if font_heading == 0 {
                h.font
            } else {
                font_heading
            };
            h.font_title = if font_title == 0 { h.font } else { font_title };
            h.font_bold = if font_bold == 0 { h.font } else { font_bold };
            v.set(h)
        });
        let cls = wide(CLASS);
        let mut wc: WNDCLASSW = zeroed();
        wc.lpfnWndProc = Some(wnd);
        wc.hInstance = instance;
        wc.hIcon = icon;
        wc.hCursor = LoadCursorW(0, 32512 as *const u16);
        wc.hbrBackground = 0;
        wc.lpszClassName = cls.as_ptr();
        if RegisterClassW(&wc) == 0 {
            msg("Không đăng ký được giao diện.", 0x10);
            return;
        }
        let mut bounds = RECT {
            left: 0,
            top: 0,
            right: scale(CLIENT_W),
            bottom: scale(CLIENT_H),
        };
        AdjustWindowRectEx(&mut bounds, style, 0, 0);
        let ww = bounds.right - bounds.left;
        let wh = bounds.bottom - bounds.top;
        let x = if have_work {
            work.left + (available_w - ww).max(0) / 2
        } else {
            i32::MIN
        };
        let y = if have_work {
            work.top + (available_h - wh).max(0) / 2
        } else {
            i32::MIN
        };
        let window = CreateWindowExW(
            0,
            cls.as_ptr(),
            wide("Network Switch 1291").as_ptr(),
            style,
            x,
            y,
            ww,
            wh,
            0,
            0,
            instance,
            null(),
        );
        if window == 0 {
            msg("Không tạo được giao diện.", 0x10);
            return;
        }
        H.with(|v| {
            let mut h = v.get();
            h.window = window;
            v.set(h)
        });
        SendMessageW(window, 0x80, 0, small_icon);
        SendMessageW(window, 0x80, 1, icon);
        controls();
        let added = tray(0);
        UI.with(|u| {
            if let Some(s) = u.borrow_mut().as_mut() {
                s.tray = added;
            }
        });
        if !added || (!tray_only && shortcut.is_none() && !chrome) {
            show();
        }
        if let Some(id) = shortcut {
            PostMessageW(window, LAUNCH, id as usize, 0);
        } else if chrome {
            PostMessageW(window, CHROME, 0, 0);
        }
        let mut m: MSG = zeroed();
        while GetMessageW(&mut m, 0, 0, 0) > 0 {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        UI.with(|u| {
            u.borrow_mut().take();
        });
        DestroyIcon(icon);
        DestroyIcon(small_icon);
        for f in [
            font,
            font_small,
            font_status,
            font_heading,
            font_title,
            font_bold,
        ] {
            if f != 0 {
                DeleteObject(f);
            }
        }
    }
}

#[cfg(test)]
mod launch_regression {
    use super::*;
    #[test]
    fn pending_session_blocks_changes_until_probe_completes() {
        let mut s=Session::default();
        assert!(!s.busy());
        s.pending=true;
        assert!(s.busy());
        s.pending=false;
        assert!(!s.busy());
    }
}
