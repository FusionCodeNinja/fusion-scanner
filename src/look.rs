//! The saved look (theme) for Fusion Scanner:
//! %LOCALAPPDATA%\FusionScanner\look.json =
//! {"linked": bool, "shared": {...}, "mediagrab": {...}, "cliptune": {...}, "resolved": {...}}
//! The page owns what a look means; this file only stores it.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub fn file(base: &Path) -> PathBuf {
    base.join("look.json")
}

fn read(p: &Path) -> Value {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).filter(|v| v.is_object()).unwrap_or(json!({}))
}

/// {linked, theme, resolved} for this app.
pub fn load(base: &Path, app: &str) -> Value {
    let v = read(&file(base));
    let linked = v.get("linked").and_then(|x| x.as_bool()).unwrap_or(true);
    let theme = if linked { v.get("shared") } else { v.get(app) }.cloned().filter(|t| t.is_object()).unwrap_or(json!({}));
    let resolved = if linked { v.get("resolved") } else { v.get(&format!("resolved_{app}")) }.cloned().unwrap_or(Value::Null);
    json!({"linked": linked, "theme": theme, "resolved": resolved})
}

pub fn save(base: &Path, app: &str, a: &Value) -> Result<(), String> {
    let p = file(base);
    let mut v = read(&p);
    let theme = a.get("theme").filter(|t| t.is_object()).cloned().ok_or("bad look")?;
    if serde_json::to_vec(&theme).map(|b| b.len()).unwrap_or(0) > 8192 {
        return Err("look too big".into());
    }
    let linked = a.get("linked").and_then(|x| x.as_bool()).unwrap_or(true);
    let resolved = a.get("resolved").cloned().unwrap_or(Value::Null);
    v["linked"] = json!(linked);
    if linked {
        v["shared"] = theme;
        v["resolved"] = resolved;
    } else {
        v[app] = theme;
        v[format!("resolved_{app}").as_str()] = resolved;
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&v).unwrap()).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
}

/// Script run before the page: hands it the saved look so the first paint is right.
pub fn init_script(base: &Path, app: &str) -> String {
    let mut v = load(base, app);
    // Fusion Scanner starts dark with square corners until a look is chosen.
    if v["theme"].as_object().map(|o| o.is_empty()).unwrap_or(true) {
        v["theme"] = json!({"preset": "fusion", "mode": "dark", "corners": "square"});
    }
    format!("window.__LOOK = {};", v)
}

/// "#rrggbb" -> (r, g, b)
pub fn rgb(h: &str) -> Option<(u8, u8, u8)> {
    let h = h.trim().trim_start_matches('#');
    if h.len() != 6 {
        return None;
    }
    let n = u32::from_str_radix(h, 16).ok()?;
    Some(((n >> 16) as u8, (n >> 8) as u8, n as u8))
}

/// Ground colour, dark flag and zoom from the saved look, for the window before the page loads.
pub fn startup(base: &Path, app: &str) -> (Option<(u8, u8, u8)>, Option<bool>, f64) {
    let r = &load(base, app)["resolved"];
    let ground = r["ground"].as_str().and_then(rgb);
    let dark = r["dark"].as_bool();
    let zoom = r["zoom"].as_f64().filter(|z| (0.5..=2.0).contains(z)).unwrap_or(1.0);
    (ground, dark, zoom)
}

#[cfg(test)]
mod look_tests {
    use super::*;

    #[test]
    fn linked_and_separate() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp/look");
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(load(&base, "cliptune")["linked"], true);
        save(&base, "mediagrab", &json!({"theme": {"preset": "neon"}, "linked": true, "resolved": {"ground": "#0a0a0f", "dark": true, "zoom": 1.12}})).unwrap();
        assert_eq!(load(&base, "cliptune")["theme"]["preset"], "neon");
        assert_eq!(startup(&base, "cliptune"), (Some((10, 10, 15)), Some(true), 1.12));
        save(&base, "cliptune", &json!({"theme": {"preset": "paper"}, "linked": false, "resolved": {"ground": "#efe9df"}})).unwrap();
        assert_eq!(load(&base, "cliptune")["theme"]["preset"], "paper");
        assert_eq!(load(&base, "cliptune")["linked"], false);
        assert!(save(&base, "x", &json!({"theme": "nope"})).is_err());
        assert!(init_script(&base, "cliptune").starts_with("window.__LOOK = {"));
        let _ = std::fs::remove_dir_all(&base);
    }
}
