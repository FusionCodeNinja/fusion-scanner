#!/bin/bash
# Rebuild the test exe, close the running app, copy it over. Relaunch separately.
# "fresh" also clears the app's data; "engines" copies the engines folder too (first time, 185 MB).
set -e
cd "$(dirname "$0")/.."
BOX="${FSCAN_TEST_HOST:-fscan-test-vm}"   # an SSH host name for the Windows test machine
cargo build --release --target x86_64-pc-windows-gnu --features test-hooks 2>&1 | grep -E "^error|^warning|Finished" -A8 || true
ssh "$BOX" 'if not exist C:\FScanTest\app mkdir C:\FScanTest\app' || true
ssh "$BOX" 'echo x > C:\FScanTest\cmd-close.txt' || true
for i in $(seq 1 30); do
  n=$(ssh "$BOX" 'tasklist /FI "IMAGENAME eq FusionScanner.exe" /NH' | grep -c FusionScanner.exe || true)
  [ "$n" = "0" ] && break; sleep 0.5
done
ssh "$BOX" 'if exist C:\FScanTest\cmd-close.txt del C:\FScanTest\cmd-close.txt' || true
scp -q target/x86_64-pc-windows-gnu/release/FusionScanner.exe "$BOX":C:/FScanTest/app/FusionScanner.exe
scp -q tests/run.ps1 tests/fixtures.ps1 "$BOX":C:/FScanTest/
for a in "$@"; do
  if [ "$a" = "engines" ]; then
    ssh "$BOX" 'if exist C:\FScanTest\app\engines rmdir /s /q C:\FScanTest\app\engines' || true
    scp -q -r engines "$BOX":C:/FScanTest/app/
  fi
  if [ "$a" = "fresh" ]; then
    ssh "$BOX" 'if exist C:\FScanTest\data rmdir /s /q C:\FScanTest\data' || true
  fi
done
echo deployed
