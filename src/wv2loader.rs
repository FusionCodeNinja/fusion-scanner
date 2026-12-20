//! WebView2Loader.dll lives inside the exe, so FusionScanner is one file.
//!
//! The vendored webview2-com-sys no longer imports the DLL; these five
//! functions stand in for it. On first use the embedded copy is written to
//! %LOCALAPPDATA%\FusionScanner\bin\WebView2Loader-<hash>.dll, opened so no one
//! can change it, checked byte for byte against the embedded copy, and only
//! then loaded by its full path.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH};

static DLL: &[u8] = include_bytes!("../vendor/webview2-com-sys/x64/WebView2Loader.dll");

type HResult = i32;
const E_FAIL: HResult = 0x80004005u32 as i32;
const FILE_SHARE_READ: u32 = 1;

static MODULE: OnceLock<Option<isize>> = OnceLock::new();

fn module() -> Option<HMODULE> {
    MODULE.get_or_init(|| load().ok().map(|m| m as isize)).map(|m| m as HMODULE)
}

fn load() -> Result<HMODULE, String> {
    use std::io::{Read, Write};
    let hash = hex8(&Sha256::digest(DLL));
    let dir = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("FusionScanner").join("bin");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(format!("WebView2Loader-{hash}.dll"));
    for attempt in 0..2 {
        // Read-only share: while we hold this, nobody can rewrite the file.
        if let Ok(mut f) = std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path) {
            let mut have = Vec::with_capacity(DLL.len());
            if f.read_to_end(&mut have).is_ok() && have == DLL {
                let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                let m = unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
                drop(f);
                return if m.is_null() { Err("LoadLibrary failed".into()) } else { Ok(m) };
            }
        }
        if attempt == 0 {
            let tmp = dir.join(format!("WebView2Loader-{hash}.{}.tmp", std::process::id()));
            let mut f = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(DLL).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
            drop(f);
            let _ = std::fs::remove_file(&path);
            if std::fs::rename(&tmp, &path).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
    Err("couldn't prepare WebView2Loader.dll".into())
}

fn hex8(b: &[u8]) -> String {
    b[..4].iter().map(|x| format!("{x:02x}")).collect()
}

fn proc(name: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    let m = module()?;
    unsafe { GetProcAddress(m, name.as_ptr()) }
}

macro_rules! forward {
    ($name:ident ( $($a:ident : $t:ty),* )) => {
        #[no_mangle]
        pub unsafe extern "system" fn $name($($a: $t),*) -> HResult {
            match proc(concat!(stringify!($name), "\0").as_bytes()) {
                Some(f) => {
                    let f: unsafe extern "system" fn($($t),*) -> HResult = std::mem::transmute(f);
                    f($($a),*)
                }
                None => E_FAIL,
            }
        }
    };
}

forward!(CompareBrowserVersions(a: *const u16, b: *const u16, r: *mut i32));
forward!(CreateCoreWebView2Environment(h: *mut c_void));
forward!(CreateCoreWebView2EnvironmentWithOptions(folder: *const u16, data: *const u16, opts: *mut c_void, h: *mut c_void));
forward!(GetAvailableCoreWebView2BrowserVersionString(folder: *const u16, v: *mut *mut u16));
forward!(GetAvailableCoreWebView2BrowserVersionStringWithOptions(folder: *const u16, opts: *mut c_void, v: *mut *mut u16));
