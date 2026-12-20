//! Windows pieces: file and folder pickers, Explorer, known folders, the
//! title bar, signatures, one window at a time, and the job that ends the
//! engines when Fusion Scanner closes.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::core::Host;

pub fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn wpath(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn com_init() {
    use windows::Win32::System::Com::*;
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    }
}

fn known(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{SHGetKnownFolderPath, KF_FLAG_DEFAULT};
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0 as *const _));
        s.map(PathBuf::from)
    }
}

pub struct NativeHost {
    pub hwnd: isize,
}

impl Host for NativeHost {
    fn pick_files(&self, title: &str, spec: &str) -> Vec<PathBuf> {
        #[cfg(feature = "test-hooks")]
        if let Some(p) = std::env::var_os("FSCAN_TEST_PICK") {
            return std::env::split_paths(&p).collect();
        }
        use windows::core::{HSTRING, PCWSTR};
        use windows::Win32::Foundation::HWND as WHWND;
        use windows::Win32::System::Com::*;
        use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
        use windows::Win32::UI::Shell::*;
        com_init();
        let mut out = Vec::new();
        unsafe {
            let Ok(d) = CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER) else { return out };
            let (n, sp) = (HSTRING::from(if spec == "*.*" { "All files" } else { "Database files" }), HSTRING::from(spec));
            let _ = d.SetFileTypes(&[COMDLG_FILTERSPEC { pszName: PCWSTR(n.as_ptr()), pszSpec: PCWSTR(sp.as_ptr()) }]);
            let _ = d.SetTitle(&HSTRING::from(title));
            if let Ok(o) = d.GetOptions() {
                let _ = d.SetOptions(o | FOS_ALLOWMULTISELECT | FOS_FILEMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR);
            }
            if d.Show(WHWND(self.hwnd as _)).is_err() {
                return out;
            }
            let Ok(items) = d.GetResults() else { return out };
            let n = items.GetCount().unwrap_or(0);
            for i in 0..n.min(5000) {
                let Ok(it) = items.GetItemAt(i) else { continue };
                if let Ok(p) = it.GetDisplayName(SIGDN_FILESYSPATH) {
                    if let Ok(s) = p.to_string() {
                        out.push(PathBuf::from(s));
                    }
                    CoTaskMemFree(Some(p.0 as *const _));
                }
            }
        }
        out
    }

    fn pick_folder(&self) -> Option<PathBuf> {
        #[cfg(feature = "test-hooks")]
        if let Some(p) = std::env::var_os("FSCAN_TEST_FOLDER") {
            return if p.is_empty() { None } else { Some(PathBuf::from(p)) };
        }
        use windows::core::HSTRING;
        use windows::Win32::Foundation::HWND as WHWND;
        use windows::Win32::System::Com::*;
        use windows::Win32::UI::Shell::*;
        com_init();
        unsafe {
            let d: IFileOpenDialog = CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
            let _ = d.SetTitle(&HSTRING::from("Choose a folder to scan"));
            if let Ok(o) = d.GetOptions() {
                let _ = d.SetOptions(o | FOS_PICKFOLDERS | FOS_PATHMUSTEXIST | FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR);
            }
            d.Show(WHWND(self.hwnd as _)).ok()?;
            let r = d.GetResult().ok()?;
            let p = r.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
            let s = p.to_string().ok();
            CoTaskMemFree(Some(p.0 as *const _));
            s.map(PathBuf::from)
        }
    }

    fn show_file(&self, p: &Path) {
        #[cfg(feature = "test-hooks")]
        if std::env::var_os("FSCAN_TEST_FOLDER").is_some() {
            return;
        }
        use windows_sys::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};
        com_init();
        let t = wpath(p);
        unsafe {
            let pidl = ILCreateFromPathW(t.as_ptr());
            if pidl.is_null() {
                return;
            }
            SHOpenFolderAndSelectItems(pidl, 0, std::ptr::null(), 0);
            ILFree(pidl);
        }
    }

    fn open_folder(&self, p: &Path) {
        #[cfg(feature = "test-hooks")]
        if std::env::var_os("FSCAN_TEST_FOLDER").is_some() {
            return;
        }
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        unsafe { ShellExecuteW(std::ptr::null_mut(), w("open").as_ptr(), wpath(p).as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL) };
    }

    fn known_dir(&self, which: &str) -> Option<PathBuf> {
        #[cfg(feature = "test-hooks")]
        if let Some(p) = std::env::var_os("FSCAN_TEST_PLACE") {
            return Some(PathBuf::from(p));
        }
        use windows::Win32::UI::Shell::*;
        known(match which {
            "downloads" => &FOLDERID_Downloads,
            "desktop" => &FOLDERID_Desktop,
            "documents" => &FOLDERID_Documents,
            _ => return None,
        })
        .filter(|p| p.is_dir())
    }

    /// The signature inside a program, checked by Windows without going online.
    fn signature(&self, p: &Path) -> u8 {
        use windows_sys::Win32::Security::WinTrust::*;
        let path = wpath(p);
        unsafe {
            let mut file: WINTRUST_FILE_INFO = std::mem::zeroed();
            file.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
            file.pcwszFilePath = path.as_ptr();
            let mut data: WINTRUST_DATA = std::mem::zeroed();
            data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
            data.dwUIChoice = WTD_UI_NONE;
            data.fdwRevocationChecks = WTD_REVOKE_NONE;
            data.dwUnionChoice = WTD_CHOICE_FILE;
            data.Anonymous.pFile = &mut file;
            data.dwStateAction = WTD_STATEACTION_VERIFY;
            data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let invalid = -1isize as HWND;
            let r = WinVerifyTrust(invalid, &mut action, &mut data as *mut _ as *mut _);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(invalid, &mut action, &mut data as *mut _ as *mut _);
            match r as u32 {
                0 => 0,
                // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN:
                // nothing inside the file. Windows' own files are signed in a catalog instead.
                0x800B0100 | 0x800B0003 | 0x800B0001 => {
                    if in_catalog(&path) {
                        0
                    } else {
                        1
                    }
                }
                // TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST, CERT_E_REVOKED: real warnings.
                0x80096010 | 0x800B0111 | 0x800B010C => 2,
                // Expired, unknown root, no way to check: common on honest files.
                _ => 3,
            }
        }
    }

    fn safe_work_dir(&self) -> Option<PathBuf> {
        if !raised_from_limited() {
            return None;
        }
        // Windows\Temp lets anyone add a folder but not touch another's files. The
        // name is new each time, and the folder must not exist yet.
        let root = PathBuf::from(std::env::var_os("SystemRoot")?).join("Temp");
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
        let d = root.join(format!("FusionScanner-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&d).ok()?;
        Some(d)
    }

    /// The zone Windows wrote beside a downloaded file (3 = internet).
    fn zone(&self, p: &Path) -> Option<u32> {
        let mut ads = p.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        let s = std::fs::read(PathBuf::from(ads)).ok()?;
        let text = String::from_utf8_lossy(&s[..s.len().min(4096)]).to_string();
        text.lines().find_map(|l| l.trim().strip_prefix("ZoneId=").and_then(|v| v.trim().parse().ok()))
    }

    fn attention(&self) {
        // Only when the window isn't the one in front.
        unsafe {
            if GetForegroundWindow() as isize == self.hwnd {
                return;
            }
            let info = FLASHWINFO { cbSize: std::mem::size_of::<FLASHWINFO>() as u32, hwnd: self.hwnd as HWND, dwFlags: FLASHW_TRAY | FLASHW_TIMERNOFG, uCount: 3, dwTimeout: 0 };
            FlashWindowEx(&info);
        }
    }

    fn look_window(&self, r: &serde_json::Value) {
        let dark = r["dark"].as_bool().unwrap_or(true);
        let cap = r["surface"].as_str().and_then(crate::look::rgb);
        let txt = r["ink"].as_str().and_then(crate::look::rgb);
        title_bar(self.hwnd, dark, cap, txt);
    }
}

/// The engines go in this job; when Fusion Scanner ends, Windows ends them too.
pub fn assign_to_job(pid: u32) {
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};
    static JOB: OnceLock<isize> = OnceLock::new();
    let job = *JOB.get_or_init(|| unsafe {
        let j = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if j.is_null() {
            return 0;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(j, JobObjectExtendedLimitInformation, &info as *const _ as _, std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32);
        j as isize
    });
    if job == 0 {
        return;
    }
    unsafe {
        let h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
        if !h.is_null() {
            AssignProcessToJobObject(job as HANDLE, h);
            CloseHandle(h);
        }
    }
}

/// A second launch brings the first window forward instead.
pub fn single_instance() -> bool {
    use windows_sys::Win32::System::Threading::CreateMutexW;
    unsafe {
        let m = CreateMutexW(std::ptr::null(), 0, w("Local\\FusionScanner-single-instance").as_ptr());
        if !m.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            // The title carries progress during a scan, so look for any top
            // window whose title ends with the app's name.
            unsafe extern "system" fn each(h: HWND, _: LPARAM) -> BOOL {
                let mut buf = [0u16; 256];
                let n = GetWindowTextW(h, buf.as_mut_ptr(), 256);
                if n > 0 && String::from_utf16_lossy(&buf[..n as usize]).ends_with("Fusion Scanner") && IsWindowVisible(h) != 0 {
                    ShowWindow(h, SW_RESTORE);
                    SetForegroundWindow(h);
                    return 0;
                }
                1
            }
            EnumWindows(Some(each), 0);
            return false;
        }
    }
    true
}

pub fn fatal(msg: &str) {
    #[cfg(feature = "test-hooks")]
    if let Some(d) = std::env::var_os("FSCAN_TEST_DATA") {
        let _ = std::fs::create_dir_all(&d);
        let _ = std::fs::write(PathBuf::from(d).join("fatal.txt"), msg);
        return;
    }
    unsafe { MessageBoxW(std::ptr::null_mut(), w(msg).as_ptr(), w("Fusion Scanner").as_ptr(), MB_ICONERROR) };
}

/// Title bar to match the look: dark mode, and on Windows 11 its exact colours.
pub fn title_bar(hwnd: isize, dark: bool, caption: Option<(u8, u8, u8)>, text: Option<(u8, u8, u8)>) {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    let cref = |(r, g, b): (u8, u8, u8)| (r as u32) | ((g as u32) << 8) | ((b as u32) << 16);
    unsafe {
        let h = hwnd as HWND;
        let d: i32 = dark as i32;
        DwmSetWindowAttribute(h, 20, &d as *const _ as _, 4);
        if let Some(c) = caption {
            let v = cref(c);
            DwmSetWindowAttribute(h, 35, &v as *const _ as _, 4);
            DwmSetWindowAttribute(h, 34, &v as *const _ as _, 4);
        }
        if let Some(t) = text {
            let v = cref(t);
            DwmSetWindowAttribute(h, 36, &v as *const _ as _, 4);
        }
    }
}

pub fn style_window(hwnd: isize, dark: bool) {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    unsafe {
        let h = hwnd as HWND;
        let pref: i32 = 2;
        DwmSetWindowAttribute(h, 33, &pref as *const _ as _, 4);
        let d: i32 = dark as i32;
        DwmSetWindowAttribute(h, 20, &d as *const _ as _, 4);
        // Windows 10 only repaints the title bar when the frame is told it changed.
        if IsWindowVisible(h) != 0 {
            let active = GetForegroundWindow() == h;
            SendMessageW(h, WM_NCACTIVATE, (!active) as usize, 0);
            SendMessageW(h, WM_NCACTIVATE, active as usize, 0);
            SetWindowPos(h, std::ptr::null_mut(), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        }
    }
}

/// True when the file's hash is listed in one of the signed catalogs Windows keeps
/// (how notepad.exe and most of System32 are signed).
fn in_catalog(wide_path: &[u16]) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    unsafe {
        let f = CreateFileW(wide_path.as_ptr(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut());
        if f == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut admin: isize = 0;
        let alg: Vec<u16> = "SHA256\0".encode_utf16().collect();
        let mut found = false;
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), alg.as_ptr(), std::ptr::null(), 0) != 0 {
            let mut hash = [0u8; 64];
            let mut len = hash.len() as u32;
            if CryptCATAdminCalcHashFromFileHandle2(admin, f, &mut len, hash.as_mut_ptr(), 0) != 0 {
                let cat = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut());
                if cat != 0 {
                    found = true;
                    CryptCATAdminReleaseCatalogContext(admin, cat, 0);
                }
            }
            CryptCATAdminReleaseContext(admin, 0);
        }
        CloseHandle(f);
        found
    }
}

/// True when this is an administrator's raised ("Run as administrator")
/// process whose everyday programs run without those rights: those programs
/// can write to the same profile folder, so nothing the raised engines run
/// from may be kept there.
fn raised_from_limited() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevationType, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut kind: i32 = 0;
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevationType, &mut kind as *mut _ as *mut _, 4, &mut len);
        CloseHandle(token);
        // TokenElevationTypeFull
        ok != 0 && kind == 2
    }
}
