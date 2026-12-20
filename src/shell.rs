//! The window: a tao window with the page in WebView2, served from the
//! `fscan` custom protocol (no TCP port). Page commands run in order on a
//! worker thread; scans and updates run on their own threads and send what
//! happens back to the page as `window.fsEvent(...)`.

use std::borrow::Cow;
use std::sync::{mpsc, Arc, Mutex};

use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::platform::windows::{IconExtWindows, WindowExtWindows};
use tao::window::{Icon, WindowBuilder};
use wry::http::{Request, Response};
use wry::{WebContext, WebViewBuilder, WebViewBuilderExtWindows};

use crate::core::{Core, Notify, Paths};
use crate::native::{self, NativeHost};

const ORIGIN: &str = "http://fscan.localhost/";
const TITLE: &str = "Fusion Scanner";

#[derive(Debug)]
enum Ev {
    Js(String),
    Zoom(f64),
    Dark(bool),
    Title(String),
}

pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

fn empty(status: u16) -> Response<Cow<'static, [u8]>> {
    Response::builder().status(status).body(Cow::Borrowed(&b""[..])).unwrap()
}

fn serve(req: Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    if req.method() != "GET" {
        return empty(405);
    }
    let path = req.uri().path().trim_start_matches('/').to_string();
    let path = if path.is_empty() { "index.html".to_string() } else { path };
    match crate::web_file(&path) {
        Some((b, ct)) => Response::builder()
            .header("Content-Type", ct)
            .header("Content-Security-Policy", CSP)
            .header("X-Content-Type-Options", "nosniff")
            .header("Cache-Control", "no-store")
            .body(Cow::Borrowed(b))
            .unwrap(),
        None => empty(404),
    }
}

fn data_dir() -> std::path::PathBuf {
    #[cfg(feature = "test-hooks")]
    if let Some(p) = std::env::var_os("FSCAN_TEST_DATA") {
        return p.into();
    }
    std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir).join("FusionScanner")
}

fn exe_dir() -> std::path::PathBuf {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf())).unwrap_or_else(|| ".".into())
}

fn trace(_s: &str) {
    #[cfg(feature = "test-hooks")]
    if let Some(d) = std::env::var_os("FSCAN_TEST_DATA") {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::PathBuf::from(d).join("trace.log")) {
            let _ = writeln!(f, "{_s}");
        }
    }
}

pub fn run() -> Result<(), String> {
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("WEBVIEW2_") {
            std::env::remove_var(&k);
        }
    }
    if !native::single_instance() {
        return Ok(());
    }
    let dir = data_dir();
    let _ = std::fs::create_dir_all(&dir);

    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let icon = Icon::from_resource(1, None).ok();
    let window = WindowBuilder::new()
        .with_title(TITLE)
        .with_resizable(true)
        .with_inner_size(LogicalSize::new(1180.0, 780.0))
        .with_min_inner_size(LogicalSize::new(860.0, 560.0))
        .with_window_icon(icon)
        .with_visible(false)
        .build(&event_loop)
        .map_err(|e| e.to_string())?;
    // On a small screen the window must fit above the taskbar, and it opens centred.
    if let Some(m) = window.current_monitor() {
        let sf = m.scale_factor().max(0.5);
        let (mw, mh) = (m.size().width as f64 / sf, m.size().height as f64 / sf);
        let (w, h) = (1180.0f64.min(mw - 40.0).max(640.0), 780.0f64.min(mh - 110.0).max(420.0));
        if w < 1180.0 || h < 780.0 {
            window.set_min_inner_size(Some(LogicalSize::new(860.0f64.min(w), 560.0f64.min(h))));
            window.set_inner_size(LogicalSize::new(w, h));
        }
        let (mx, my) = (m.position().x as f64 / sf, m.position().y as f64 / sf);
        window.set_outer_position(tao::dpi::LogicalPosition::new(mx + ((mw - w) / 2.0).max(0.0), my + ((mh - 70.0 - h) / 2.0).max(0.0)));
    }
    let hwnd = window.hwnd() as isize;
    let (ground, saved_dark, zoom) = crate::look::startup(&dir, "fusionscanner");
    let dark = saved_dark.unwrap_or(true);
    native::style_window(hwnd, dark);
    let bg = ground.map(|(r, g, b)| (r, g, b, 255)).unwrap_or((16, 18, 22, 255));

    let np = Mutex::new(proxy.clone());
    let notify: Notify = Arc::new(move |v: serde_json::Value| {
        // Progress goes in the title bar, so it shows on the taskbar too.
        if v["t"] == "title" {
            let _ = np.lock().unwrap_or_else(|e| e.into_inner()).send_event(Ev::Title(v["text"].as_str().unwrap_or(TITLE).to_string()));
            return;
        }
        let _ = np.lock().unwrap_or_else(|e| e.into_inner()).send_event(Ev::Js(format!("window.fsEvent({v})")));
    });
    let exe = exe_dir();
    let env = |k: &str, d: &str| std::env::var_os(k).map(std::path::PathBuf::from).unwrap_or_else(|| d.into());
    let paths = Paths {
        engines: exe.join("engines"),
        data: dir.clone(),
        program_data: env("ProgramData", "C:\\ProgramData"),
        program_files: env("ProgramFiles", "C:\\Program Files"),
        system32: env("SystemRoot", "C:\\Windows").join("System32"),
    };
    trace("window made");
    let core = Core::new(Box::new(NativeHost { hwnd }), paths, notify, cfg!(feature = "test-hooks"));
    trace("core made");
    let quit = core.shared.clone();

    let (tx, rx) = mpsc::channel::<(u64, String, serde_json::Value)>();
    let wp = Mutex::new(proxy.clone());
    std::thread::spawn(move || {
        let mut core = core;
        let wp = std::sync::Arc::new(wp);
        fn reply<T: 'static>(wp: &Mutex<tao::event_loop::EventLoopProxy<T>>, id: u64, r: std::thread::Result<Result<serde_json::Value, String>>, wrap: fn(String) -> T) {
            if id == 0 {
                return;
            }
            let js = match r {
                Ok(Ok(v)) => format!("window.fsReply({id},true,{v})"),
                Ok(Err(e)) => format!("window.fsReply({id},false,{})", serde_json::Value::String(e)),
                Err(_) => format!("window.fsReply({id},false,\"Something went wrong. Try again.\")"),
            };
            let _ = wp.lock().unwrap_or_else(|e| e.into_inner()).send_event(wrap(js));
        }
        for (id, cmd, args) in rx {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| core.handle(&cmd, &args)));
            reply(&wp, id, r, Ev::Js);
        }
    });

    trace("worker started");
    let mut ctx = WebContext::new(Some(dir.join("WebView2")));
    let drop_tx = Mutex::new(tx.clone());
    let ipc_tx = Mutex::new(tx);
    let zoom_proxy = Mutex::new(proxy.clone());
    #[allow(unused_mut)]
    let mut args = String::from("--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,AutofillServerCommunication");
    #[cfg(feature = "test-hooks")]
    if let Ok(extra) = std::env::var("FSCAN_TEST_BROWSER_ARGS") {
        args.push(' ');
        args.push_str(&extra);
    }
    #[cfg(feature = "test-hooks")]
    if let Some(p) = std::env::var("FSCAN_DEBUG_PORT").ok().and_then(|p| p.parse::<u16>().ok()) {
        args.push_str(&format!(" --remote-debugging-port={p} --remote-debugging-address=127.0.0.1"));
    }
    let webview = WebViewBuilder::new(&window)
        .with_additional_browser_args(args)
        .with_web_context(&mut ctx)
        .with_incognito(true)
        .with_asynchronous_custom_protocol("fscan".into(), move |req, responder| {
            std::thread::spawn(move || responder.respond(serve(req)));
        })
        .with_initialization_script(&crate::look::init_script(&dir, "fusionscanner"))
        .with_url(format!("{ORIGIN}index.html"))
        .with_browser_accelerator_keys(false)
        .with_devtools(false)
        .with_hotkeys_zoom(false)
        .with_background_color(bg)
        .with_ipc_handler(move |req: Request<String>| {
            if !req.uri().to_string().starts_with(ORIGIN) {
                return;
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(req.body()) else { return };
            let id = v.get("id").and_then(|x| x.as_u64()).unwrap_or(0);
            let cmd = v.get("cmd").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let args = v.get("args").cloned().unwrap_or(serde_json::json!({}));
            #[cfg(feature = "test-hooks")]
            let test_paths = std::env::var_os("FSCAN_TEST_PICK").is_some();
            #[cfg(not(feature = "test-hooks"))]
            let test_paths = false;
            if cmd.is_empty() || (cmd == "import_paths" && !test_paths) {
                // Dropped files only arrive through the drop handler below.
                return;
            }
            if cmd == "look_window" {
                if let Some(z) = args.get("zoom").and_then(|z| z.as_f64()).filter(|z| (0.5..=2.0).contains(z)) {
                    let _ = zoom_proxy.lock().unwrap_or_else(|e| e.into_inner()).send_event(Ev::Zoom(z));
                }
                if let Some(d) = args.get("dark").and_then(|d| d.as_bool()) {
                    let _ = zoom_proxy.lock().unwrap_or_else(|e| e.into_inner()).send_event(Ev::Dark(d));
                }
            }
            let _ = ipc_tx.lock().unwrap_or_else(|e| e.into_inner()).send((id, cmd, args));
        })
        .with_navigation_handler(|u: String| u.starts_with(ORIGIN))
        .with_new_window_req_handler(|_| false)
        .with_download_started_handler(|_, _| false)
        .build()
        .map_err(|e| format!("Couldn't start the Microsoft Edge WebView2 runtime. Install it from Microsoft and try again.\n\n{e}"))?;
    trace("webview made");
    listen_for_dropped_files(&webview, drop_tx, Mutex::new(proxy.clone()));
    reload_if_the_page_dies(&webview);
    if zoom != 1.0 {
        let _ = webview.zoom(zoom);
    }
    window.set_visible(true);

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                // A scan changes nothing on disk, so closing mid-scan is safe; the engines end with the app.
                window.set_visible(false);
                quit.shutdown();
                std::process::exit(0);
            }
            Event::UserEvent(Ev::Title(t)) => window.set_title(&t),
            // The title bar follows a light or dark theme as soon as one is picked.
            Event::UserEvent(Ev::Dark(d)) => native::style_window(hwnd, d),
            Event::UserEvent(Ev::Zoom(z)) => {
                let _ = webview.zoom(z);
            }
            Event::UserEvent(Ev::Js(js)) => {
                let _ = webview.evaluate_script(&js);
            }
            _ => {}
        }
    });
}

/// The page runs in a process of its own. If that process dies the window
/// would stay blank for good, so the page is loaded again; a scan that was
/// running carries on and reports when it is done.
fn reload_if_the_page_dies(webview: &wry::WebView) {
    use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED;
    use webview2_com::ProcessFailedEventHandler;
    use wry::WebViewExtWindows;
    let Ok(core) = (unsafe { webview.controller().CoreWebView2() }) else { return };
    let handler = ProcessFailedEventHandler::create(Box::new(move |sender, args| {
        let (Some(sender), Some(args)) = (sender, args) else { return Ok(()) };
        let mut kind = Default::default();
        unsafe { args.ProcessFailedKind(&mut kind)? };
        if kind == COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED {
            let _ = unsafe { sender.Reload() };
        }
        Ok(())
    }));
    let mut token = Default::default();
    let _ = unsafe { core.add_ProcessFailed(&handler, &mut token) };
}

/// Files and folders dragged in from File Explorer. The page can't see where
/// a dropped file lives on disk, so it hands the dropped File objects to
/// WebView2 (`chrome.webview.postMessageWithAdditionalObjects`), which gives
/// us their real paths.
fn listen_for_dropped_files(webview: &wry::WebView, tx: Mutex<mpsc::Sender<(u64, String, serde_json::Value)>>, proxy: Mutex<tao::event_loop::EventLoopProxy<Ev>>) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2File, ICoreWebView2WebMessageReceivedEventArgs2};
    use webview2_com::{take_pwstr, WebMessageReceivedEventHandler};
    use windows::core::{Interface, PWSTR};
    use wry::WebViewExtWindows;
    let Ok(core) = (unsafe { webview.controller().CoreWebView2() }) else { return };
    let mut seen = std::collections::HashSet::<u64>::new();
    let handler = WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        #[cfg(feature = "test-hooks")]
        if let Ok(d) = std::env::var("FSCAN_TEST_LOG") {
            use std::io::Write;
            let mut b = PWSTR::null();
            let body = if unsafe { args.TryGetWebMessageAsString(&mut b) }.is_ok() { take_pwstr(b) } else { "?".into() };
            if body.contains("fsDrop") {
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(&d).join("drops.log")) {
                    let _ = writeln!(f, "msg {body}");
                }
            }
        }
        let mut src = PWSTR::null();
        unsafe { args.Source(&mut src)? };
        if !take_pwstr(src).starts_with(ORIGIN) {
            return Ok(());
        }
        let mut body = PWSTR::null();
        if unsafe { args.TryGetWebMessageAsString(&mut body) }.is_err() {
            return Ok(());
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&take_pwstr(body)) else { return Ok(()) };
        let Some(id) = v.get("fsDrop").and_then(|x| x.as_u64()) else { return Ok(()) };
        // Tell the page it arrived, so it stops sending it again.
        let _ = proxy.lock().unwrap_or_else(|e| e.into_inner()).send_event(Ev::Js(format!("window.fsDropAck && window.fsDropAck({id})")));
        if !seen.insert(id) {
            return Ok(()); // sent again while the first one was on its way
        }
        let mut paths: Vec<String> = Vec::new();
        if let Ok(a2) = args.cast::<ICoreWebView2WebMessageReceivedEventArgs2>() {
            if let Ok(objs) = unsafe { a2.AdditionalObjects() } {
                let mut n = 0u32;
                let _ = unsafe { objs.Count(&mut n) };
                for i in 0..n.min(10000) {
                    let Ok(o) = (unsafe { objs.GetValueAtIndex(i) }) else { continue };
                    let Ok(f) = o.cast::<ICoreWebView2File>() else { continue };
                    let mut p = PWSTR::null();
                    if unsafe { f.Path(&mut p) }.is_ok() {
                        let p = take_pwstr(p);
                        if !p.is_empty() {
                            paths.push(p);
                        }
                    }
                }
            }
        }
        #[cfg(feature = "test-hooks")]
        if let Ok(d) = std::env::var("FSCAN_TEST_LOG") {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(&d).join("drops.log")) {
                let _ = writeln!(f, "drop {id} {paths:?}");
            }
        }
        let _ = tx.lock().unwrap_or_else(|e| e.into_inner()).send((id, "import_paths".into(), serde_json::json!({"paths": paths})));
        Ok(())
    }));
    let mut token = Default::default();
    let _ = unsafe { core.add_WebMessageReceived(&handler, &mut token) };
}
