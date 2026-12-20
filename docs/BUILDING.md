# Building Fusion Scanner

The app is cross-compiled from Linux to 64-bit Windows. That is the only setup that has been used and
tested. Building on Windows itself with the GNU toolchain should work, but has not been tried.

## 1. Tools

```bash
# Rust, with the Windows target
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
rustup target add x86_64-pc-windows-gnu

# The Windows linker and resource compiler (Debian or Ubuntu)
sudo apt install mingw-w64
```

`build.rs` calls `x86_64-w64-mingw32-windres` to embed the icon, the version details and the manifest.

## 2. Build

```bash
cargo build --release --target x86_64-pc-windows-gnu
```

The result is `target/x86_64-pc-windows-gnu/release/FusionScanner.exe`.

## 3. The engines folder

The exe expects an `engines` folder beside it:

```
FusionScanner.exe
engines/
    clamav/
        clamd.exe, clamscan.exe, freshclam.exe and their DLLs
        certs/
        database/       main.cvd, daily.cvd, bytecode.cvd
    yara/
        yara64.exe, yarac64.exe
        rules/
            core.yarc   the compiled rules
            core.json   {"name":"core","built":"2026-12-13","rules":5089}
```

- **ClamAV:** the official 64-bit Windows zip from [clamav.net](https://www.clamav.net/downloads).
  The release uses 1.5.5. Run `freshclam` once, or download the three `.cvd` files, to fill `database`.
- **YARA:** the 64-bit Windows zip from the [YARA releases](https://github.com/VirusTotal/yara/releases).
  The release uses 4.6.0.
- **Rules:** the `core` package from [YARA Forge](https://github.com/YARAHQ/yara-forge/releases).
  Compile it with `yarac64 yara-rules-core.yar core.yarc`.

A warning about that last step. Antivirus programs take the readable rule file for malware, because
it is full of malware signatures. Microsoft Defender deletes it within seconds. Compile it on a machine
or in a folder where that will not happen, and never ship the `.yar` text. That is also why this repo
has no rule file in it.

The simplest route is to copy the `engines` folder out of a [release zip](../../../releases/latest).

Microsoft Defender needs nothing: the app finds `MpCmdRun.exe` on the PC. Without Defender, that
engine shows as not available and the others still run.

## 4. Tests

```bash
cargo test          # the unit tests, which run on Linux
```

The Python tests drive the real exe on a Windows machine over SSH:

```bash
export FSCAN_TEST_HOST=my-windows-box     # an SSH host name
tests/redeploy.sh engines fresh           # builds with test hooks and copies everything over
python3 tests/backend_test.py             # 102 checks, no window
python3 tests/ui_test.py                  # 64 page checks, needs Playwright and Chrome on the box
```

They need a build made with `--features test-hooks`. That build can run without its window
(`--selftest`) and can serve its page to a browser (`--serve`). A release build contains none of that.

The tests make their own harmless files. The "virus" is a 44-byte marker file, and the test adds a
ClamAV signature that names exactly that file.
