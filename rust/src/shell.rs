use std::{
    ffi::c_void,
    io,
    mem::{size_of, transmute, zeroed},
    path::Path,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE},
    System::{Diagnostics::ToolHelp::*, RemoteDesktop::ProcessIdToSessionId},
    UI::{Controls::Dialogs::*, Shell::*},
};
use winreg::{enums::*, RegKey};
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
pub fn from_wide(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|v| *v == 0).unwrap_or(s.len())])
}
pub fn pick_exe(owner: isize) -> Option<String> {
    unsafe {
        let mut b = vec![0u16; 32768];
        let f = wide("Executable files (*.exe)\0*.exe\0");
        let t = wide("Select application EXE");
        let mut o: OPENFILENAMEW = zeroed();
        o.lStructSize = size_of::<OPENFILENAMEW>() as u32;
        o.hwndOwner = owner;
        o.lpstrFilter = f.as_ptr();
        o.lpstrFile = b.as_mut_ptr();
        o.nMaxFile = b.len() as u32;
        o.lpstrTitle = t.as_ptr();
        o.Flags = 0x00001000 | 0x00000800 | 0x00000008 | 0x00080000;
        if GetOpenFileNameW(&mut o) == 0 {
            None
        } else {
            Some(from_wide(&b))
        }
    }
}
pub fn startup_command() -> io::Result<String> {
    Ok(format!("\"{}\" --tray", std::env::current_exe()?.display()))
}
fn run_key(flags: u32) -> io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", flags)
}
pub fn startup_value() -> String {
    run_key(KEY_QUERY_VALUE)
        .and_then(|k| k.get_value("NetworkSwitch1291"))
        .unwrap_or_default()
}
pub fn startup_on() -> bool {
    startup_command()
        .map(|v| v.eq_ignore_ascii_case(&startup_value()))
        .unwrap_or(false)
}
pub fn set_startup(on: bool) -> io::Result<()> {
    let k = run_key(KEY_SET_VALUE)?;
    if on {
        k.set_value("NetworkSwitch1291", &startup_command()?)
    } else {
        match k.delete_value("NetworkSwitch1291") {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            v => v,
        }
    }
}
pub fn chrome_running() -> io::Result<bool> {
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let result = (|| {
            let mut p: PROCESSENTRY32W = zeroed();
            p.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(h, &mut p) == 0 {
                return Err(io::Error::last_os_error());
            }
            loop {
                if from_wide(&p.szExeFile).eq_ignore_ascii_case("chrome.exe") {
                    let mut a = 0;
                    let mut b = 0;
                    if ProcessIdToSessionId(std::process::id(), &mut a) == 0
                        || ProcessIdToSessionId(p.th32ProcessID, &mut b) == 0
                        || a == b
                    {
                        return Ok(true);
                    }
                }
                if Process32NextW(h, &mut p) == 0 {
                    if GetLastError() == 18 {
                        return Ok(false);
                    }
                    return Err(io::Error::last_os_error());
                }
            }
        })();
        CloseHandle(h);
        result
    }
}
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
const CLS: Guid = Guid {
    a: 0x21401,
    b: 0,
    c: 0,
    d: [0xc0, 0, 0, 0, 0, 0, 0, 0x46],
};
const IID: Guid = Guid {
    a: 0x214f9,
    b: 0,
    c: 0,
    d: [0xc0, 0, 0, 0, 0, 0, 0, 0x46],
};
const PERSIST: Guid = Guid {
    a: 0x10b,
    b: 0,
    c: 0,
    d: [0xc0, 0, 0, 0, 0, 0, 0, 0x46],
};
#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(p: *const c_void, mode: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(
        cls: *const Guid,
        outer: *mut c_void,
        ctx: u32,
        iid: *const Guid,
        out: *mut *mut c_void,
    ) -> i32;
}
fn hr(v: i32) -> io::Result<()> {
    if v < 0 {
        Err(io::Error::other(format!("HRESULT 0x{:08X}", v as u32)))
    } else {
        Ok(())
    }
}
unsafe fn slot(p: *mut c_void, n: usize) -> usize {
    *(*(p as *const *const usize)).add(n)
}
struct Com(*mut c_void);
impl Drop for Com {
    fn drop(&mut self) {
        unsafe {
            let f: extern "system" fn(*mut c_void) -> u32 = transmute(slot(self.0, 2));
            f(self.0);
        }
    }
}
struct Init;
impl Drop for Init {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
pub fn desktop() -> io::Result<std::path::PathBuf> {
    unsafe {
        let mut b = [0u16; 260];
        hr(SHGetFolderPathW(0, 0x10, 0, 0, b.as_mut_ptr()))?;
        Ok(from_wide(&b).into())
    }
}
pub fn save_link(dest: &Path, target: &Path, icon: &str, args: &str) -> io::Result<()> {
    unsafe {
        hr(CoInitializeEx(null(), 2))?;
        let _init = Init;
        let mut p = null_mut();
        hr(CoCreateInstance(&CLS, null_mut(), 1, &IID, &mut p))?;
        let link = Com(p);
        let parent = target.parent().unwrap_or(Path::new(""));
        for (n, s) in [
            (20, target.to_string_lossy().into_owned()),
            (11, args.to_owned()),
            (9, parent.to_string_lossy().into_owned()),
            (7, "Open saved application via Network Switch 1291".into()),
        ] {
            let f: extern "system" fn(*mut c_void, *const u16) -> i32 = transmute(slot(link.0, n));
            hr(f(link.0, wide(&s).as_ptr()))?;
        }
        let set_icon: extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
            transmute(slot(link.0, 17));
        hr(set_icon(link.0, wide(icon).as_ptr(), 0))?;
        let query: extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            transmute(slot(link.0, 0));
        let mut p = null_mut();
        hr(query(link.0, &PERSIST, &mut p))?;
        let persist = Com(p);
        let save: extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
            transmute(slot(persist.0, 6));
        hr(save(persist.0, wide(&dest.to_string_lossy()).as_ptr(), 1))
    }
}
