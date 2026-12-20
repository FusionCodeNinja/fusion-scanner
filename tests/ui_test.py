"""Fusion Scanner page test on a Windows test machine: the real page and the real backend with its
real engines, in Chrome 156 (same engine family as the WebView2 157 the app uses), driven over CDP.
The app's own window (WebView2 host, title bar, real drag and drop) is NOT covered here.
    python3 tests/ui_test.py
"""
import json, os, subprocess, sys, time, urllib.request
from playwright.sync_api import sync_playwright

BOX = os.environ.get("FSCAN_TEST_HOST", "fscan-test-vm")   # an SSH host name for the Windows test machine
VERSION = [l.split('"')[1] for l in open(os.path.join(os.path.dirname(__file__), "..", "Cargo.toml")) if l.startswith("version")][0]
SHOTS = os.environ.get("FSCAN_SHOTS", os.path.join(os.path.dirname(__file__), "..", "shots"))
os.makedirs(SHOTS, exist_ok=True)
F = "C:\\FScanTest\\files"
res, logs = [], []


def check(name, ok, info=""):
    res.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{str(info)[:500]}]" if info != "" and not ok else ""), flush=True)


def ssh(cmd, timeout=300):
    r = subprocess.run(["ssh", BOX, cmd], capture_output=True, timeout=timeout)
    return "\n".join(l for l in r.stdout.decode("utf-8", "replace").splitlines() if "post-quantum" not in l and "store now" not in l and "openssh.com" not in l)


def wait(pg, js, secs=60, what=""):
    """Polls with evaluate (wait_for_function needs eval, which the page's CSP forbids)."""
    t = time.time()
    while time.time() - t < secs:
        try:
            v = pg.evaluate(js)
            if v:
                return v
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(what or js)


def shot(pg, name):
    pg.screenshot(path=os.path.join(SHOTS, name + ".png"))


def text(pg, sel):
    return pg.evaluate("(s) => { const e = document.querySelector(s); return e ? e.innerText : null; }", sel)


def visible(pg, sel):
    return pg.evaluate("(s) => { const e = document.querySelector(s); if (!e) return false; const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; }", sel)


def nav(pg, page):
    pg.click(f'.nav-b[data-page="{page}"]')
    wait(pg, f"!document.getElementById('p-{page}').hidden", 5)


def confirm(pg, label):
    wait(pg, "!!document.querySelector('.dlg-back')", 5, "dialog")
    pg.click(f'.dlg button:has-text("{label}")')
    wait(pg, "!document.querySelector('.dlg-back')", 5, "dialog gone")


def hook(pg):
    """Counts finished scans, so a test can wait for the next one and not see the last one's screen."""
    pg.evaluate("(() => { if (window.__hooked) return; window.__hooked = true; window.__dones = 0; const o = window.fsEvent; window.fsEvent = (e) => { if (e.t === 'done') window.__dones++; o(e); }; })()")


def start(pg, action):
    """Runs `action` (which starts a scan) and waits for that scan to finish."""
    hook(pg)
    n = pg.evaluate("window.__dones")
    action()
    wait(pg, f"window.__dones > {n} && !document.getElementById('scanDone').hidden", 300, "the scan to finish")
    time.sleep(0.3)


def scan_done(pg, secs=240):
    wait(pg, "!document.getElementById('scanDone').hidden", secs, "scan to finish")
    time.sleep(0.3)


def main():
    ssh("powershell -NoProfile -ExecutionPolicy Bypass -File C:\\FScanTest\\fixtures.ps1")
    ssh("if exist C:\\FScanTest\\data rmdir /s /q C:\\FScanTest\\data")
    subprocess.run(["scp", "-q", os.path.join(os.path.dirname(__file__), "ui.ps1"), f"{BOX}:C:/FScanTest/ui.ps1"], check=True)
    runner = subprocess.Popen(["ssh", "-L", "9345:127.0.0.1:9345", BOX, "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\FScanTest\\ui.ps1"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for _ in range(80):
            try:
                urllib.request.urlopen("http://127.0.0.1:9345/json/version", timeout=1)
                break
            except Exception:
                time.sleep(0.5)
        with sync_playwright() as p:
            b = p.chromium.connect_over_cdp("http://127.0.0.1:9345")
            pg = [x for c in b.contexts for x in c.pages if "9346" in x.url][0]
            pg.on("console", lambda m: logs.append(f"{m.type}: {m.text}") if m.type in ("error", "warning") else None)
            pg.on("pageerror", lambda e: logs.append(f"pageerror: {e}"))
            pg.set_viewport_size({"width": 1200, "height": 800})
            run(pg)
            real = [l for l in logs if "favicon" not in l]
            check("the page logged no errors", not real, real[:8])
    finally:
        ssh("echo x > C:\\FScanTest\\cmd-close.txt")
        try:
            runner.wait(timeout=30)
        except Exception:
            runner.kill()
    bad = [n for n, ok in res if not ok]
    print(f"\n{len(res) - len(bad)} of {len(res)} passed" + ("" if not bad else "\nFAILED:\n  " + "\n  ".join(bad)))
    sys.exit(1 if bad else 0)


def run(pg):
    # ---------------------------------------------------------- first screen
    wait(pg, f"document.getElementById('ver').textContent.includes('{VERSION}')", 30, "the page to start")
    wait(pg, "document.querySelectorAll('#strip .eng').length === 4", 10)
    wait(pg, "!/Asking Windows/.test(document.getElementById('strip').innerText)", 30)
    strip = text(pg, "#strip")
    check("the four engines are shown with their state", all(k in strip for k in ("ClamAV", "Microsoft Defender", "YARA rules", "Fusion checks")) and "virus patterns" in strip and "rules" in strip, strip)
    check("no engine is in trouble at the start", pg.evaluate("document.querySelectorAll('#strip .eng.bad').length") == 0, strip)
    look = pg.evaluate("window.Look.get()")
    check("the app starts in the Fusion dark look with square corners", look["preset"] == "fusion" and look["mode"] == "dark" and look["corners"] == "square", look)
    check("the nav marks the current page", pg.evaluate("document.querySelector('.nav-b[aria-current=page]').dataset.page") == "scan")
    check("nothing scrolls sideways at 1200 wide", pg.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
    shot(pg, "ui-01-idle")
    pg.set_viewport_size({"width": 860, "height": 560})
    time.sleep(0.3)
    check("nothing scrolls sideways at the smallest window (860x560)", pg.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth && document.getElementById('main').scrollWidth <= document.getElementById('main').clientWidth + 1"))
    check("the scan buttons are on screen at the smallest window", visible(pg, "#pickFiles") and pg.evaluate("document.getElementById('pickFolder').getBoundingClientRect().bottom <= innerHeight"))
    shot(pg, "ui-02-idle-small")
    pg.set_viewport_size({"width": 1200, "height": 800})

    # ---------------------------------------------------------- a scan
    pg.click("#pickFolder")
    wait(pg, "!document.getElementById('scanRun').hidden", 10, "the running screen")
    check("the running screen names the folder", F in text(pg, "#runTitle"), text(pg, "#runTitle"))
    check("Stop is offered while scanning", visible(pg, "#stopBtn"))
    time.sleep(1.5)
    shot(pg, "ui-03-running")
    nav(pg, "engines")
    check("Update is switched off during a scan", pg.evaluate("document.getElementById('updateAll').disabled && [...document.querySelectorAll('#engineCards .btn')].filter(b => /Update/.test(b.textContent)).every(b => b.disabled)"))
    nav(pg, "scan")
    scan_done(pg)
    check("the banner says 2 threats", text(pg, "#banTitle") == "2 threats found" and "threat" in pg.evaluate("document.getElementById('banner').className"), text(pg, "#banTitle"))
    bt = text(pg, "#banText")
    check("the banner names the engines that checked", all(k in bt for k in ("47 files", "ClamAV", "Microsoft Defender", "YARA rules", "Fusion checks")), bt)
    rows = pg.evaluate("[...document.querySelectorAll('#doneList .item')].map(i => [i.dataset.verdict, i.dataset.name, i.querySelector('.item-why').innerText])")
    check("the list shows the 2 threats then the suspicious file", [r[0] for r in rows] == ["threat", "threat", "suspicious"] and rows[2][1] == "invoice.pdf", rows)
    check("each row says why", "Fusion.Test.Marker" in rows[0][2] and len(rows[2][2]) > 10, rows)
    ft = text(pg, "#filters")
    check("the filter tabs count Found and Clean", "Found (3)" in ft and "Clean (44)" in ft, ft)
    check("Quarantine all is offered for 2 threats", visible(pg, "#quarAll"))
    check("the done strip says every engine finished", pg.evaluate("[...document.querySelectorAll('#doneStrip .eng')].every(e => /Finished/.test(e.innerText))"), text(pg, "#doneStrip"))
    shot(pg, "ui-04-results")

    # ---------------------------------------------------------- one file opened
    pg.click("#doneList .item:nth-child(1) .item-head")
    body = text(pg, "#doneList .item:nth-child(1) .item-body")
    check("an opened file shows its place, size, SHA-256 and each engine's answer", all(k in body for k in ("Location", "SHA-256", "ClamAV", "Fusion.Test.Marker", "Microsoft Defender", "Clean", "YARA rules", "Fusion checks")), body)
    check("the actions are offered", all(k in body for k in ("Quarantine", "Delete for good", "Show in folder", "Copy SHA-256")), body)
    shot(pg, "ui-05-file-open")
    first = rows[0][1]
    pg.click('#doneList .item:nth-child(1) .item-body button:has-text("Quarantine")')
    wait(pg, "document.querySelector('#doneList .item').classList.contains('gone')", 15, "the row to be marked")
    check("after quarantine the banner counts what is left", text(pg, "#banTitle") == "1 of 2 threats still to deal with", text(pg, "#banTitle"))
    check("the row says In quarantine and offers no more actions", "In quarantine" in text(pg, "#doneList .item:nth-child(1) .item-why") and "Delete for good" not in text(pg, "#doneList .item:nth-child(1)"), text(pg, "#doneList .item:nth-child(1)"))
    wait(pg, "!document.getElementById('qCount').hidden", 5)
    check("the Quarantine tab shows a count of 1", text(pg, "#qCount") == "1")
    check("Quarantine all goes away with one threat left", not visible(pg, "#quarAll"))
    check("a toast confirmed it", "is in quarantine" in (text(pg, "#toasts") or ""), text(pg, "#toasts"))

    # ---------------------------------------------------------- delete, with its confirm
    pg.click("#doneList .item:nth-child(3) .item-head")
    pg.click('#doneList .item:nth-child(3) .item-body button:has-text("Delete for good")')
    wait(pg, "!!document.querySelector('.dlg-back')", 5)
    dlg = text(pg, ".dlg")
    check("Delete asks first and names the file", "invoice.pdf" in dlg and "Recycle Bin" in dlg, dlg)
    check("the dialog keeps the path and the warning on separate lines", pg.evaluate("getComputedStyle(document.querySelector('.dlg p')).whiteSpace") == "pre-line")
    check("Cancel has the focus first", pg.evaluate("document.activeElement.textContent") == "Cancel")
    shot(pg, "ui-06-confirm")
    pg.keyboard.press("Escape")
    wait(pg, "!document.querySelector('.dlg-back')", 5)
    check("Escape closes the dialog and deletes nothing", "True" in ssh(f"powershell -NoProfile -Command \"Test-Path '{F}\\sub\\invoice.pdf'\""))
    pg.click('#doneList .item:nth-child(3) .item-body button:has-text("Delete for good")')
    confirm(pg, "Delete")
    wait(pg, "document.querySelector('#doneList .item:nth-child(3)').classList.contains('gone')", 15)
    check("Delete removes the file", "False" in ssh(f"powershell -NoProfile -Command \"Test-Path '{F}\\sub\\invoice.pdf'\""))

    # ---------------------------------------------------------- clean files
    pg.click('#filters [data-filter="clean"]')
    n = pg.evaluate("document.querySelectorAll('#doneList .item').length")
    check("the Clean tab lists the 44 clean files", n == 44, n)
    pg.evaluate("[...document.querySelectorAll('#doneList .item')].find(i => i.dataset.name === 'notepad.exe').querySelector('.item-head').click()")
    nb = pg.evaluate("[...document.querySelectorAll('#doneList .item')].find(i => i.dataset.name === 'notepad.exe').innerText")
    check("notepad.exe shows a valid signature", "signature is valid" in nb, nb)
    check("a clean file offers Quarantine but not Delete for good", "Quarantine" in nb and "Delete for good" not in nb, nb)
    pg.click('#filters [data-filter="found"]')

    # ---------------------------------------------------------- quarantine page
    nav(pg, "quarantine")
    wait(pg, "document.querySelectorAll('#quarList .qrow').length === 1", 10)
    q = text(pg, "#quarList")
    check("the Quarantine page lists the file, why and where from", first in q and "Fusion.Test.Marker" in q and "C:\\FScanTest\\files" in q, q)
    shot(pg, "ui-07-quarantine")
    pg.click('#quarList button:has-text("Put back")')
    confirm(pg, "Put back")
    wait(pg, "/Quarantine is empty/.test(document.getElementById('quarList').innerText)", 15)
    check("Put back empties the list and the count", pg.evaluate("document.getElementById('qCount').hidden"))

    # ---------------------------------------------------------- history
    nav(pg, "history")
    wait(pg, "document.querySelectorAll('#histList .item').length === 1", 10)
    hrow = text(pg, "#histList .item")
    check("History has the scan with its result", "2 threats, 1 suspicious" in hrow.lower() and F in hrow and "47 files" in hrow, hrow)
    pg.click("#histList .item-head")
    check("opening it lists what was found", "Fusion.Test.Marker" in text(pg, "#histList .item-body") and "invoice.pdf" in text(pg, "#histList .item-body"), text(pg, "#histList .item-body"))
    shot(pg, "ui-08-history")

    # ---------------------------------------------------------- engines page and an update
    nav(pg, "engines")
    cards = text(pg, "#engineCards")
    check("the Engines page has a card for each engine", pg.evaluate("document.querySelectorAll('#engineCards .card').length") == 4 and "daily" in cards and "Loaded in memory" in cards, cards)
    shot(pg, "ui-09-engines")
    pg.click('#engineCards .card[data-engine="yara"] button:has-text("Update")')
    wait(pg, "/Failed: |Done: /.test(document.getElementById('updLog').textContent)", 300, "the update to end")
    log = text(pg, "#updLog")
    check("the update log shows what happened in plain words", "YARA rules" in log and ("internet" in log or "updated" in log), log)
    wait(pg, "!document.getElementById('updateAll').disabled", 20)
    check("YARA still has its rules after the update attempt", pg.evaluate("/[\\d,]+ rules/.test(document.querySelector('#engineCards .card[data-engine=yara] .state').innerText)"), text(pg, '#engineCards .card[data-engine="yara"]'))
    pg.click('#engineCards button:has-text("Free up memory")')
    wait(pg, "/Not loaded yet/.test(document.getElementById('engineCards').innerText)", 15)
    check("Free up memory unloads ClamAV", "0" in ssh("powershell -NoProfile -Command \"(Get-Process clamd -ErrorAction SilentlyContinue | Measure-Object).Count\""))

    # ---------------------------------------------------------- settings
    nav(pg, "settings")
    check("Settings lists the six switches and the size limit", pg.evaluate("document.querySelectorAll('#settings input[type=checkbox]').length") == 6 and pg.evaluate("document.getElementById('set-maxMb').value") == "1000")
    shot(pg, "ui-10-settings")
    pg.click("#set-yara")
    pg.click("#set-defender")
    time.sleep(0.6)
    nav(pg, "scan")
    start(pg, lambda: pg.click("#againBtn"))
    ds = text(pg, "#doneStrip")
    check("engines switched off say so on the result", ds.count("Switched off for this scan") == 2, ds)
    check("scan again finds both threats (one was put back)", text(pg, "#banTitle") == "2 threats found", text(pg, "#banTitle"))
    check("the banner lists only the engines that ran", "Defender" not in text(pg, "#banText") and "YARA" not in text(pg, "#banText"), text(pg, "#banText"))
    nav(pg, "settings")
    for k in ("clamav", "checks"):
        pg.click(f"#set-{k}")
    time.sleep(0.6)
    nav(pg, "scan")
    start(pg, lambda: pg.click("#againBtn"))
    check("with every engine off the banner is not green and says why", text(pg, "#banTitle") == "No antivirus ran" and "partial" in pg.evaluate("document.getElementById('banner').className") and "Every engine is switched off" in text(pg, "#banText"), (text(pg, "#banTitle"), text(pg, "#banText")))
    shot(pg, "ui-11-nothing-ran")
    nav(pg, "history")
    wait(pg, "document.querySelectorAll('#histList .item').length === 3", 10)
    check("History doesn't call that scan clean either", "no antivirus ran" in text(pg, "#histList .item:nth-child(1)").lower(), text(pg, "#histList .item:nth-child(1)"))
    nav(pg, "settings")
    for k in ("clamav", "checks", "yara", "defender"):
        pg.click(f"#set-{k}")
    time.sleep(0.6)
    check("the switches are all back on", pg.evaluate("[...document.querySelectorAll('#settings input[type=checkbox]')].filter(b => b.checked).length") == 5)

    # ---------------------------------------------------------- stop, and a reload mid-scan
    nav(pg, "scan")
    pg.evaluate("window.ipc.postMessage(JSON.stringify({id: 900001, cmd: 'import_paths', args: {paths: ['C:\\\\Windows\\\\System32']}}))")
    wait(pg, "!document.getElementById('scanRun').hidden", 10)
    wait(pg, "/of [\\d,]+ files/.test(document.getElementById('runCount').innerText) && !/^0 of/.test(document.getElementById('runCount').innerText)", 240, "files to start being scanned")
    shot(pg, "ui-12-big-scan")
    check("the progress bar moves", pg.evaluate("parseFloat(document.getElementById('barFill').style.width) > 0"))
    pg.reload()
    wait(pg, f"document.getElementById('ver').textContent.includes('{VERSION}')", 30)
    check("after the page reloads mid-scan it shows the scan, with Stop", not pg.evaluate("document.getElementById('scanRun').hidden") and visible(pg, "#stopBtn"))
    pg.click("#stopBtn")
    scan_done(pg, 120)
    check("Stop ends the scan and the banner says so", "Stopped before the end" in text(pg, "#banTitle") or "stopped early" in text(pg, "#banTitle"), text(pg, "#banTitle"))
    check("a stopped scan is not green", "clean" not in pg.evaluate("document.getElementById('banner').className"))
    shot(pg, "ui-13-stopped")
    pg.click("#newBtn")
    check("New scan goes back to the first screen", visible(pg, "#dropbox"))

    # ---------------------------------------------------------- looks
    pg.click("#lookBtn")
    wait(pg, "window.Look.isOpen()", 5)
    names = pg.evaluate("[...document.querySelectorAll('.lk-preset')].map(b => b.innerText.trim())")
    check("the Colours panel offers the app's own themes", all(n in names for n in ("Fusion", "Carbon", "Terminal", "Crimson", "Midnight", "Amber", "Synthwave", "Arctic", "Slate")), names)
    shot(pg, "ui-14-colours-panel")
    seen = {}
    for name in ("Terminal", "Synthwave", "Arctic", "Slate", "Fusion"):
        pg.click(f'.lk-preset:has-text("{name}")')
        time.sleep(0.4)
        cs = pg.evaluate("(() => { const s = getComputedStyle(document.documentElement); return [s.getPropertyValue('--accent').trim(), s.getPropertyValue('--ground').trim(), s.getPropertyValue('--c-threat').trim()]; })()")
        seen[name] = cs
        ratio = pg.evaluate("(() => { const p = window.Look.palette(); return window.Look._contrast(p.ink, p.surface); })()")
        check(f"{name}: text is readable on its panel colour", ratio >= 4.5, ratio)
        shot(pg, f"ui-15-look-{name.lower()}")
    check("each theme really changes the colours", len({tuple(v) for v in seen.values()}) == 5, seen)
    pg.click('.lk-seg button:has-text("Round")')
    check("Corners changes the corner size", pg.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--r-sm').trim()") != "2px")
    pg.click('.lk-seg button:has-text("Square")')
    pg.click('.lk-seg button:has-text("Largest")')
    time.sleep(0.3)
    check("the largest text still fits without sideways scrolling", pg.evaluate("document.documentElement.scrollWidth <= document.documentElement.clientWidth"))
    shot(pg, "ui-16-largest-text")
    pg.click('.lk-seg button:has-text("Normal")')
    pg.keyboard.press("Escape")
    time.sleep(0.3)
    saved = ssh("type C:\\FScanTest\\data\\look.json")
    check("the chosen look is saved for next time", '"fusion"' in saved and '"square"' in saved, saved)

    # ---------------------------------------------------------- keyboard
    pg.keyboard.press("Tab")
    check("Tab moves to a control with a visible focus ring", pg.evaluate("(() => { const a = document.activeElement; if (!a || a === document.body) return false; const s = getComputedStyle(a); return s.outlineStyle !== 'none' || s.boxShadow !== 'none'; })()"))


if __name__ == "__main__":
    main()
