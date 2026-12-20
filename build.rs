//! Icon, version info and the manifest, compiled with
//! windres and linked straight in (the winres crate can report success while
//! embedding nothing, so the resource is compiled and linked by hand).
use std::path::PathBuf;
use std::process::Command;

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-changed=assets/fusionscanner.ico");
    println!("cargo:rerun-if-changed=fusionscanner.manifest");
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico = dir.join("assets/fusionscanner.ico");
    let man = dir.join("fusionscanner.manifest");
    let v = std::env::var("CARGO_PKG_VERSION").unwrap();
    let p: Vec<&str> = v.split('.').collect();
    let rc = format!(
        r#"1 ICON "{ico}"
1 24 "{man}"
1 VERSIONINFO
FILEVERSION {a},{b},{c},0
PRODUCTVERSION {a},{b},{c},0
FILEOS 0x4
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "LinderFusion Tech\0"
      VALUE "FileDescription", "FusionScanner\0"
      VALUE "FileVersion", "{v}\0"
      VALUE "InternalName", "FusionScanner\0"
      VALUE "LegalCopyright", "LinderFusion Tech\0"
      VALUE "OriginalFilename", "FusionScanner.exe\0"
      VALUE "ProductName", "FusionScanner\0"
      VALUE "ProductVersion", "{v}\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        ico = ico.display().to_string().replace('\\', "\\\\"),
        man = man.display().to_string().replace('\\', "\\\\"),
        a = p[0], b = p.get(1).unwrap_or(&"0"), c = p.get(2).unwrap_or(&"0")
    );
    let rc_path = out.join("fusionscanner.rc");
    let obj = out.join("fusionscanner_res.o");
    std::fs::write(&rc_path, rc).unwrap();
    let ok = Command::new("x86_64-w64-mingw32-windres")
        .arg("--input").arg(&rc_path).arg("--output").arg(&obj).arg("--output-format=coff")
        .status().expect("windres").success();
    assert!(ok && obj.exists(), "windres failed");
    println!("cargo:rustc-link-arg-bins={}", obj.display());
}
