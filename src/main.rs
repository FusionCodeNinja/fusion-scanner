//! Fusion Scanner for Windows: drop in any file or folder and it is checked
//! by several engines at once: ClamAV, Microsoft Defender, YARA rules and the
//! app's own checks. The engines sit in the `engines` folder beside the exe.

#![cfg_attr(windows, windows_subsystem = "windows")]
#![cfg_attr(not(windows), allow(dead_code))]

mod checks;
mod clam;
mod core;
mod look;
#[cfg(windows)]
mod native;
mod others;
#[cfg(all(windows, feature = "test-hooks"))]
mod selftest;
#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod wv2loader;

/// The page's files, compiled into the exe.
pub fn web_file(path: &str) -> Option<(&'static [u8], &'static str)> {
    Some(match path {
        "index.html" => (include_bytes!("../web/index.html"), "text/html; charset=utf-8"),
        "app.css" => (include_bytes!("../web/app.css"), "text/css"),
        "app.js" => (include_bytes!("../web/app.js"), "text/javascript"),
        "theme.js" => (include_bytes!("../web/theme.js"), "text/javascript"),
        "theme.css" => (include_bytes!("../web/theme.css"), "text/css"),
        "inter.woff2" => (include_bytes!("../web/inter.woff2"), "font/woff2"),
        "Inter-OFL.txt" => (include_bytes!("../web/Inter-OFL.txt"), "text/plain; charset=utf-8"),
        _ => return None,
    })
}

#[cfg(windows)]
fn main() {
    #[cfg(feature = "test-hooks")]
    {
        let a: Vec<String> = std::env::args().collect();
        if a.len() == 4 && a[1] == "--selftest" {
            return selftest::run(&a[2], &a[3]);
        }
        if a.len() == 3 && a[1] == "--serve" {
            return selftest::serve(a[2].parse().unwrap_or(9346));
        }
    }
    if let Err(e) = shell::run() {
        native::fatal(&e);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Fusion Scanner runs on Windows. On Linux only the tests run (cargo test).");
}

#[cfg(test)]
mod tests;
