"""Fusion Scanner backend test: the real exe on a Windows test machine, driven without its window
(FusionScanner.exe --selftest), against the real engines.
    python3 tests/backend_test.py [stage ...]      stages: basic actions engines stop soak update eicar
Run tests/redeploy.sh first (with "engines" the first time).
"""
import json, subprocess, sys, time, os

import tempfile
BOX = os.environ.get("FSCAN_TEST_HOST", "fscan-test-vm")   # an SSH host name for the Windows test machine
TMP = tempfile.mkdtemp(prefix="fscan-bt-")
F = "C:\\FScanTest\\files"
res = []


def check(name, ok, info=""):
    res.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{str(info)[:400]}]" if info != "" and not ok else ""), flush=True)


def ssh(cmd, timeout=900):
    r = subprocess.run(["ssh", BOX, cmd], capture_output=True, timeout=timeout)
    return "\n".join(l for l in r.stdout.decode("utf-8", "replace").splitlines() if "post-quantum" not in l and "store now" not in l and "openssh.com" not in l)


def ps(script, timeout=900):
    p = TMP + "/s.ps1"
    open(p, "w", encoding="utf-8-sig").write(script + "\n'SENTINEL'\n")
    subprocess.run(["scp", "-q", p, f"{BOX}:C:/FScanTest/s.ps1"], check=True)
    out = ssh("powershell -NoProfile -ExecutionPolicy Bypass -File C:\\FScanTest\\s.ps1", timeout)
    assert "SENTINEL" in out, out
    return out.replace("SENTINEL", "").strip()


def run(steps, env=None, timeout=1800, fresh=False):
    """Runs the steps in one app session and returns (replies by step, events, raw lines)."""
    if fresh:
        ssh("if exist C:\\FScanTest\\data rmdir /s /q C:\\FScanTest\\data")
    json.dump(steps, open(TMP + "/steps.json", "w"))
    subprocess.run(["scp", "-q", TMP + "/steps.json", f"{BOX}:C:/FScanTest/steps.json"], check=True)
    e = {"FSCAN_TEST_DATA": "C:\\FScanTest\\data", "FSCAN_TEST_FOLDER": F, "FSCAN_TEST_PICK": F + "\\notes.txt"}
    e.update(env or {})
    sets = "".join(f'set "{k}={v}"&& ' for k, v in e.items())
    ssh(f'del C:\\FScanTest\\out.jsonl 2>nul & {sets}start /wait C:\\FScanTest\\app\\FusionScanner.exe --selftest C:\\FScanTest\\steps.json C:\\FScanTest\\out.jsonl', timeout)
    subprocess.run(["scp", "-q", f"{BOX}:C:/FScanTest/out.jsonl", TMP + "/out.jsonl"], check=True)
    lines = [json.loads(l) for l in open(TMP + "/out.jsonl", encoding="utf-8") if l.strip()]
    replies = {l["step"]: l for l in lines if "cmd" in l}
    waits = {l["step"]: l for l in lines if "waited" in l}
    events = [l["ev"] for l in lines if "ev" in l]
    assert lines and lines[-1].get("end"), "the app did not finish its steps: " + json.dumps(lines[-3:])[:600]
    return replies, events, waits


def dones(events):
    return [e for e in events if e["t"] == "done"]


def by_name(done, name):
    return [f for f in done["files"] if f["name"] == name]


def stage_basic():
    ps("& C:\\FScanTest\\fixtures.ps1 | Out-Null")
    r, ev, w = run([{"cmd": "init"}, {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300}, {"cmd": "engines"}], fresh=True)
    init = r[0]["value"]
    check("init answers", r[0]["ok"], r[0])
    for k in ("clamav", "yara", "defender", "checks"):
        check(f"{k} is installed", init["engines"][k]["installed"] is True, init["engines"][k])
    check("ClamAV database is read", init["engines"]["clamav"]["ready"] and init["engines"]["clamav"]["signatures"] > 300000, init["engines"]["clamav"])
    check("YARA rules are read", init["engines"]["yara"]["rules"] > 1000, init["engines"]["yara"])
    check("the scan finished", w[1]["arrived"], w[1])
    d = dones(ev)[0]
    s = d["summary"]
    check("47 files scanned", s["files"] == 47 and s["total"] == 47, s)
    for k in ("clamav", "yara", "defender", "checks"):
        check(f"{k} ran", s["engines"][k]["state"] == "ok", s["engines"][k])
    m = by_name(d, "marker.bin")
    check("ClamAV names the marker file", len(m) == 1 and m[0]["verdict"] == "threat" and any(h["engine"] == "clamav" and "Fusion.Test.Marker" in h["name"] for h in m[0]["hits"]), m)
    u = [f for f in d["files"] if f["path"].startswith(F + "\\unicode")]
    check("a name with other letters is scanned and named too", len(u) == 1 and u[0]["verdict"] == "threat" and "\u00e4" in u[0]["name"] and "\u65e5" in u[0]["name"], u)
    check("2 threats counted", s["threats"] == 2, s)
    inv = by_name(d, "invoice.pdf")
    check("the disguised program is suspicious", len(inv) == 1 and inv[0]["verdict"] == "suspicious" and any(n["suspicious"] for n in inv[0]["notes"]), inv)
    check("the honest pdf is clean", by_name(d, "report.pdf")[0]["verdict"] == "clean", by_name(d, "report.pdf"))
    note = by_name(d, "notepad.exe")[0]
    check("notepad.exe is clean", note["verdict"] == "clean", note)
    check("notepad.exe is seen as signed (Windows catalog)", any("valid" in n["text"] for n in note["notes"]) and not any("Not signed" in n["text"] for n in note["notes"]), note["notes"])
    check("each match says whether it names malware", m[0]["hits"][0].get("strong") is True, m[0]["hits"])
    check("nothing was skipped or closed", s["skipped"] == 0 and s["closed"] == 0 and s["cloud"] == 0 and s["kept"] == s["listed"] == 47, s)
    check("every file has a SHA-256", all(len(f["sha256"]) == 64 for f in d["files"]), [f["name"] for f in d["files"] if len(f["sha256"]) != 64])
    sha = ps(f"(Get-FileHash '{F}\\notepad.exe' -Algorithm SHA256).Hash.ToLower()")
    check("the SHA-256 matches Windows' own", note["sha256"] == sha, (note["sha256"], sha))
    check("threats are listed first", [f["verdict"] for f in d["files"]][:3] == ["threat", "threat", "suspicious"], [f["verdict"] for f in d["files"]][:5])
    check("all 47 files are listed (small scan)", len(d["files"]) == 47 and s["listedAll"], len(d["files"]))
    check("ClamAV reported loading then ready", [e["state"] for e in ev if e["t"] == "engine" and e["engine"] == "clamav"][:2] == ["loading", "ready"], [e for e in ev if e["t"] == "engine"])
    check("ClamAV stays loaded", r[2]["value"]["clamav"]["loaded"] is True, r[2]["value"]["clamav"])
    left = ps("(Get-Process clamd,yara64 -ErrorAction SilentlyContinue | Measure-Object).Count")
    check("no engine process is left after the app ends", left.strip() == "0", left)
    print(f"   scan took {s['seconds']:.1f}s, ClamAV load {[e.get('seconds') for e in ev if e['t']=='engine' and e.get('state')=='ready']}")


def stage_actions():
    ps("& C:\\FScanTest\\fixtures.ps1 | Out-Null")
    before = ps(f"(Get-FileHash '{F}\\sub\\deep\\marker.bin' -Algorithm SHA256).Hash")
    steps = [
        {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300},      # 0  scan 1
        {"cmd": "quarantine", "args": {"scan": 1, "id": 0}},                                  # 1  sub\deep\marker.bin
        {"cmd": "quarantine", "args": {"scan": 1, "id": 0}},                                  # 2  twice
        {"cmd": "quarantine", "args": {"scan": 1, "id": 1}},                                  # 3  the unicode one
        {"cmd": "delete", "args": {"scan": 1, "id": 2}},                                      # 4  invoice.pdf
        {"cmd": "delete", "args": {"scan": 1, "id": 999}},                                    # 5
        {"cmd": "quarantine", "args": {"scan": 7, "id": 3}},                                  # 6  stale scan
        {"cmd": "quarantine_list"},                                                           # 7
        {"cmd": "history"},                                                                   # 8
        {"cmd": "rescan", "wait": "done", "timeout": 300},                                    # 9  scan 2
        {"cmd": "quarantine", "args": {"scan": 1, "id": 3}},                                  # 10 old scan id
        {"cmd": "delete", "args": {"scan": 2, "id": 0}},                                      # 11 a clean file
        {"cmd": "quarantine", "args": {"scan": 2, "id": 0, "path": "C:\\Windows\\notepad.exe"}},  # 12 wrong path
        {"append": F + "\\notes.txt"},                                                        # 13 the file changes
        {"cmd": "quarantine", "args": {"scan": 2, "id": -1}},                                 # 14 filled in below: notes.txt
    ]
    # notes.txt sorts last among the 44 clean files left in scan 2 (many\, notepad.exe, notes.txt, sub\).
    steps[14]["args"]["id"] = 41
    r, ev, w = run(steps, fresh=True)
    d1 = dones(ev)[0]
    check("the first threat is sub\\deep\\marker.bin", d1["files"][0]["path"].endswith("sub\\deep\\marker.bin"), d1["files"][0]["path"])
    check("quarantine works", r[1]["ok"] and r[1]["value"]["state"] == "quarantined", r[1])
    check("quarantining twice is refused", not r[2]["ok"], r[2])
    check("a file with other letters in its name can be quarantined", r[3]["ok"] and r[3]["value"]["state"] == "quarantined", r[3])
    check("delete works", r[4]["ok"] and r[4]["value"]["state"] == "deleted", r[4])
    check("a file that isn't in the scan is refused", not r[5]["ok"], r[5])
    check("an action on another scan is refused", not r[6]["ok"], r[6])
    q = r[7]["value"]
    check("quarantine lists both", len(q) == 2 and q[0]["from"].endswith("marker.bin") and q[0]["id"] != q[1]["id"], q)
    gone = ps(f"(Test-Path '{F}\\sub\\deep\\marker.bin'); (Test-Path '{F}\\sub\\invoice.pdf'); (Get-ChildItem '{F}\\unicode' | Measure-Object).Count; (Get-ChildItem C:\\FScanTest\\data\\quarantine -Filter *.fsq | Measure-Object).Count")
    check("the files left their folders and two are held", gone.split() == ["False", "False", "0", "2"], gone)
    held = ps("$f = Get-ChildItem C:\\FScanTest\\data\\quarantine -Filter *.fsq | Select-Object -First 1; (Get-FileHash $f.FullName -Algorithm SHA256).Hash")
    check("the held copy is scrambled", held.strip() != before.strip(), (held, before))
    check("history has the scan with 3 findings", len(r[8]["value"]) == 1 and len(r[8]["value"][0]["findings"]) == 3, r[8]["value"][0]["findings"] if r[8]["value"] else r[8])
    d2 = dones(ev)[1]
    check("scan again finds nothing left", d2["summary"]["threats"] == 0 and d2["summary"]["suspicious"] == 0 and d2["summary"]["files"] == 44, d2["summary"])
    check("the old scan's findings can't be acted on after a new scan", not r[10]["ok"], r[10])
    check("a clean file can't be deleted for good", not r[11]["ok"] and "Quarantine it instead" in r[11]["error"], r[11])
    check("a path that doesn't match the finding is refused", not r[12]["ok"] and "Nothing was changed" in r[12]["error"], r[12])
    check("the test picked notes.txt", d2["files"][41]["name"] == "notes.txt", d2["files"][41]["path"])
    check("a file that changed since the scan is not quarantined", not r[14]["ok"] and "changed since" in r[14]["error"], r[14])
    still = ps(f"(Test-Path '{F}\\notes.txt'); (Test-Path '{F}\\many\\file1.txt'); (Get-ChildItem C:\\FScanTest\\data\\quarantine -Filter *.fsq | Measure-Object).Count")
    check("the refused files are all still in place", still.split() == ["True", "True", "2"], still)
    # Put one back in a second session: quarantine must survive closing the app.
    qid = q[0]["id"]
    r, ev, w = run([{"cmd": "quarantine_list"}, {"cmd": "quarantine_restore", "args": {"id": qid}}, {"cmd": "quarantine_restore", "args": {"id": qid}},
                    {"cmd": "quarantine_delete", "args": {"id": q[1]["id"]}}, {"cmd": "quarantine_list"}, {"cmd": "quarantine_delete", "args": {"id": "..\\..\\settings"}},
                    {"cmd": "history_clear"}, {"cmd": "history"}])
    check("quarantine is still there after a restart", len(r[0]["value"]) == 2, r[0])
    check("put back works", r[1]["ok"] and r[1]["value"]["to"].endswith("marker.bin"), r[1])
    check("putting back twice is refused", not r[2]["ok"], r[2])
    after = ps(f"(Get-FileHash '{F}\\sub\\deep\\marker.bin' -Algorithm SHA256).Hash")
    check("the file put back is byte for byte the original", after.strip() == before.strip(), (after, before))
    check("delete from quarantine works", r[3]["ok"] and r[4]["value"] == [], (r[3], r[4]))
    check("a made-up quarantine id is refused", not r[5]["ok"], r[5])
    left = ps("(Get-ChildItem C:\\FScanTest\\data\\quarantine -Filter *.fsq | Measure-Object).Count; Test-Path C:\\FScanTest\\data\\settings.json")
    check("no held copy is left behind", left.split()[0] == "0", left)
    check("history clears", r[7]["value"] == [], r[7])


def stage_engines():
    ps("& C:\\FScanTest\\fixtures.ps1 | Out-Null")
    steps = [
        {"cmd": "settings_set", "args": {"clamav": False}},                                               # 0
        {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300},                  # 1
        {"cmd": "settings_set", "args": {"clamav": True, "defender": False, "yara": False, "checks": False}},  # 2
        {"cmd": "import_paths", "args": {"paths": [F + "\\sub"]}, "wait": "done", "timeout": 300},        # 3
        {"cmd": "settings_set", "args": {"defender": True, "yara": True, "checks": True, "keepLoaded": False}},  # 4
        {"cmd": "import_paths", "args": {"paths": [F + "\\sub\\deep\\marker.bin", F + "\\notes.txt"]}, "wait": "done", "timeout": 300},  # 5
        {"sleep": 1500},
        {"cmd": "engines"},                                                                               # 7
        {"cmd": "settings_set", "args": {"keepLoaded": True, "maxMb": 100}},                              # 8
        {"cmd": "import_paths", "args": {"paths": ["C:\\FScanTest\\big"]}, "wait": "done", "timeout": 600},  # 9
        {"cmd": "import_paths", "args": {"paths": ["C:\\FScanTest\\nothing-here"]}},                      # 10
        {"cmd": "scan_folder", "wait": "done", "timeout": 300},                                           # 11 the picker (test folder)
        {"cmd": "scan_files", "wait": "done", "timeout": 300},                                            # 12 the picker (notes.txt)
        {"cmd": "settings_set", "args": {"maxMb": 1000}},                                                 # 13
    ]
    # A 150 MB file of zeros with the marker's bytes nowhere in it: over the 100 MB limit set in step 8.
    ps("New-Item -ItemType Directory -Force C:\\FScanTest\\big | Out-Null; $f=[IO.File]::Create('C:\\FScanTest\\big\\large.bin'); $f.SetLength(150MB); $f.Close(); [IO.File]::WriteAllText('C:\\FScanTest\\big\\small.txt','x')")
    r, ev, w = run(steps, fresh=True)
    d = dones(ev)
    check("with ClamAV off the marker isn't named", d[0]["summary"]["threats"] == 0 and d[0]["summary"]["engines"]["clamav"]["state"] == "off", d[0]["summary"])
    check("with ClamAV off, the checks still flag the disguised program", d[0]["summary"]["suspicious"] == 1, d[0]["summary"])
    check("ClamAV alone still names the marker", d[1]["summary"]["threats"] == 1 and d[1]["summary"]["suspicious"] == 0, d[1]["summary"])
    check("the other engines say off", all(d[1]["summary"]["engines"][k]["state"] == "off" for k in ("defender", "yara", "checks")), d[1]["summary"]["engines"])
    check("two dropped files are both scanned", d[2]["summary"]["files"] == 2 and d[2]["summary"]["threats"] == 1, d[2]["summary"])
    check("ClamAV unloads after the scan when told not to stay loaded", r[7]["value"]["clamav"]["loaded"] is False, r[7]["value"]["clamav"])
    big = by_name(d[3], "large.bin")
    check("a file over the size limit is reported, not called clean by ClamAV", len(big) == 1 and any("Too big for ClamAV and YARA" in n["text"] for n in big[0]["notes"]) and big[0]["skipped"] == ["clamav", "yara"], big)
    check("the summary counts the skipped file", d[3]["summary"]["skipped"] == 1, d[3]["summary"])
    check("the big-file scan finished with both files", d[3]["summary"]["files"] == 2, d[3]["summary"])
    check("a path that isn't there is refused", not r[10]["ok"], r[10])
    check("Choose a folder scans the picked folder", d[4]["summary"]["files"] == 47, d[4]["summary"])
    check("Choose files scans the picked file", d[5]["summary"]["files"] == 1 and d[5]["files"][0]["name"] == "notes.txt", d[5]["summary"])
    ps("Remove-Item C:\\FScanTest\\big -Recurse -Force")


def stage_stop():
    steps = [
        {"cmd": "import_paths", "args": {"paths": ["C:\\Windows\\System32"]}, "wait": "count", "timeout": 120},   # 0
        {"sleep": 25000},
        {"cmd": "import_paths", "args": {"paths": [F]}},                                                          # 2 refused: one at a time
        {"cmd": "update", "args": {"what": "yara"}},                                                              # 3 refused during a scan
        {"cmd": "stop", "wait": "done", "timeout": 120},                                                          # 4
        {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300},                          # 5 works again
    ]
    r, ev, w = run(steps, fresh=True)
    d = dones(ev)
    check("a second scan is refused while one runs", not r[2]["ok"] and "already running" in r[2]["error"], r[2])
    check("an update is refused while a scan runs", not r[3]["ok"], r[3])
    check("Stop ends the scan", w[4]["arrived"] and d[0]["summary"]["stopped"] is True, w[4])
    check("Stop is quick", w[4]["ms"] < 30000, w[4])
    check("a stopped scan says how far it got", 0 <= d[0]["summary"]["files"] < d[0]["summary"]["total"], d[0]["summary"])
    check("the next scan works after a stop", len(d) == 2 and d[1]["summary"]["files"] == 47 and d[1]["summary"]["stopped"] is False, d[1]["summary"] if len(d) > 1 else d)
    left = ps("(Get-Process clamd,yara64,MpCmdRun -ErrorAction SilentlyContinue | Measure-Object).Count")
    check("no engine process is left after stopping", left.strip() == "0", left)
    print(f"   stopped after {d[0]['summary']['files']} of {d[0]['summary']['total']} files, stop took {w[4]['ms']} ms")


def stage_soak():
    t = time.time()
    r, ev, w = run([{"cmd": "import_paths", "args": {"paths": ["C:\\Windows\\System32"]}, "wait": "done", "timeout": 3400}], fresh=True, timeout=3600)
    check("a whole System32 scan finishes", w[0]["arrived"], w[0])
    d = dones(ev)[0]
    s = d["summary"]
    print(f"   {s['files']} files, {s['bytes']/1e9:.2f} GB, {s['seconds']:.0f}s, threats {s['threats']}, suspicious {s['suspicious']}, unreadable {s['errors']}, engines {json.dumps(s['engines'])[:300]}")
    for f in d["files"]:
        if f["verdict"] in ("threat", "suspicious"):
            print("   ", f["verdict"], f["path"], f["hits"], [n["text"][:70] for n in f["notes"] if n["suspicious"]])
    check("no Windows file is called a threat", s["threats"] == 0, [f["path"] for f in d["files"] if f["verdict"] == "threat"][:10])
    check("all four engines ran on it", all(s["engines"][k]["state"] == "ok" for k in s["engines"]), s["engines"])
    check("every file was reached", s["files"] == s["total"] and s["total"] > 3000, s)
    mem = ps("(Get-Process clamd -ErrorAction SilentlyContinue | Measure-Object).Count")
    check("nothing left running", mem.strip() == "0", mem)


def stage_update():
    ps("& C:\\FScanTest\\fixtures.ps1 | Out-Null")
    # This box has no internet, so each update must fail cleanly and leave the engines working.
    steps = [
        {"cmd": "update", "args": {"what": "clamav"}, "wait": "update_done", "what": "clamav", "timeout": 300},   # 0
        {"cmd": "update", "args": {"what": "yara"}, "wait": "update_done", "what": "yara", "timeout": 300},       # 1
        {"cmd": "update", "args": {"what": "all"}, "wait": "update_done", "what": "defender", "timeout": 1500},   # 2
        {"sleep": 1500},
        {"cmd": "engines"},                                                                                       # 4
        {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300},                          # 5
    ]
    r, ev, w = run(steps, fresh=True)
    ud = [e for e in ev if e["t"] == "update_done"]
    # This box can still look names up, and ClamAV checks its version that way: "already up to date" is a true answer here.
    check("the ClamAV update ends with a plain message", w[0]["arrived"] and (ud[0]["ok"] is False and "internet" in ud[0]["msg"] or ud[0]["ok"] is True and "up to date" in ud[0]["msg"]), ud[:1])
    print("   ClamAV update said:", ud[0]["msg"])
    check("the YARA update fails with a plain message when offline", w[1]["arrived"] and ud[1]["ok"] is False and "internet" in ud[1]["msg"], ud[1:2])
    check("Update everything tries all three and finishes", len(ud) >= 5, [(u["what"], u["ok"]) for u in ud])
    e = r[4]["value"]
    check("ClamAV's database is intact after failed updates", e["clamav"]["ready"] and e["clamav"]["signatures"] > 300000, e["clamav"])
    check("YARA's rules are intact after failed updates", e["yara"]["ready"] and e["yara"]["rules"] > 1000, e["yara"])
    d = dones(ev)[0]
    check("scanning still works after failed updates", d["summary"]["threats"] == 2 and all(d["summary"]["engines"][k]["state"] == "ok" for k in ("clamav", "yara")), d["summary"])
    # Import for a PC with no internet.
    ps("""New-Item -ItemType Directory -Force C:\\FScanTest\\imp | Out-Null
Copy-Item C:\\FScanTest\\app\\engines\\clamav\\database\\daily.cvd C:\\FScanTest\\imp\\daily.cvd -Force
[IO.File]::WriteAllText('C:\\FScanTest\\imp\\junk.cvd', 'this is not a database')
[IO.File]::WriteAllText('C:\\FScanTest\\imp\\good.yar', "/*`n * Name: handmade`n * Creation Date: 2026-12-18`n * Number of Rules: 2`n */`nrule FUSION_TEST_NOTES { strings: `$a = `"hello from the test`" condition: `$a }`nrule FUSION_TEST_MARK { strings: `$a = `"HARMLESS-TEST-MARKER`" condition: `$a }`n")
[IO.File]::WriteAllText('C:\\FScanTest\\imp\\bad.yar', "rule BROKEN { strings: `$a = condition: }`n")
[IO.File]::WriteAllText('C:\\FScanTest\\imp\\readme.txt', 'x')
[IO.File]::WriteAllText('C:\\FScanTest\\imp\\empty.yar', "// nothing here`n")
New-Item -ItemType Directory -Force C:\\FScanTest\\imp\\cut | Out-Null
$b = [IO.File]::ReadAllBytes('C:\\FScanTest\\app\\engines\\clamav\\database\\daily.cvd'); [IO.File]::WriteAllBytes('C:\\FScanTest\\imp\\cut\\daily.cvd', $b[0..2000000])""")
    I = "C:\\FScanTest\\imp\\"
    r, ev, w = run([{"cmd": "import_db"}, {"cmd": "engines"}], env={"FSCAN_TEST_PICK": I + "bad.yar"})
    check("broken rules are refused", not r[0]["ok"] and "weren't used" in r[0]["error"], r[0])
    check("the old rules stay after a refused import", r[1]["value"]["yara"]["rules"] > 1000, r[1]["value"]["yara"])
    r, ev, w = run([{"cmd": "import_db"}], env={"FSCAN_TEST_PICK": I + "junk.cvd"})
    check("a file that isn't a database is refused", not r[0]["ok"] and "isn't a ClamAV database" in r[0]["error"], r[0])
    r, ev, w = run([{"cmd": "import_db"}, {"cmd": "engines"}], env={"FSCAN_TEST_PICK": I + "empty.yar"})
    check("a rules file with no rules is refused", not r[0]["ok"] and "no rules" in r[0]["error"] and r[1]["value"]["yara"]["rules"] > 1000, r[0])
    r, ev, w = run([{"cmd": "import_db"}, {"cmd": "engines"}, {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300}], env={"FSCAN_TEST_PICK": I + "cut\\daily.cvd"})
    check("a cut-off database download is refused", not r[0]["ok"] and "wasn't used" in r[0]["error"], r[0])
    check("ClamAV still works after the refused database", r[1]["value"]["clamav"]["ready"] and dones(ev)[0]["summary"]["threats"] == 2 and dones(ev)[0]["summary"]["engines"]["clamav"]["state"] == "ok", dones(ev)[0]["summary"])
    r, ev, w = run([{"cmd": "import_db"}], env={"FSCAN_TEST_PICK": I + "readme.txt"})
    check("another file type is refused", not r[0]["ok"], r[0])
    r, ev, w = run([{"cmd": "import_db"}, {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300}], env={"FSCAN_TEST_PICK": I + "daily.cvd"})
    check("a real ClamAV database file is imported", r[0]["ok"] and "version" in r[0]["value"]["done"][0], r[0])
    check("ClamAV works with the imported database", dones(ev)[0]["summary"]["threats"] == 2, dones(ev)[0]["summary"])
    r, ev, w = run([{"cmd": "import_db"}, {"cmd": "import_paths", "args": {"paths": [F]}, "wait": "done", "timeout": 300}, {"cmd": "engines"}], env={"FSCAN_TEST_PICK": I + "good.yar"})
    check("handmade rules are imported", r[0]["ok"], r[0])
    d = dones(ev)[0]
    n = by_name(d, "notes.txt")
    check("YARA names a file with the imported rule", len(n) == 1 and any(h["engine"] == "yara" and h["name"] == "FUSION_TEST_NOTES" for h in n[0]["hits"]) and n[0]["verdict"] == "suspicious", n)
    u = [f for f in d["files"] if f["path"].startswith(F + "\\unicode")]
    check("YARA's match on a name with other letters lands on the right file", len(u) == 1 and len(d["files"]) == 47 and any(h["engine"] == "yara" and h["name"] == "FUSION_TEST_MARK" for h in u[0]["hits"]) and "\u65e5" in u[0]["name"], [(f["path"], f["hits"], f["errors"]) for f in d["files"] if "nicode" in f["path"] or f["errors"]])
    check("the Engines page shows the imported rule set", r[2]["value"]["yara"]["rules"] == 2 and r[2]["value"]["yara"]["name"] == "handmade", r[2]["value"]["yara"])
    ps("Remove-Item C:\\FScanTest\\imp -Recurse -Force; Remove-Item C:\\FScanTest\\data\\yara -Recurse -Force -ErrorAction SilentlyContinue")


def stage_odd():
    ps("& C:\\FScanTest\\fixtures.ps1 | Out-Null")
    # Two files Windows would mix up: a harmless "setup.exe" and the marker as "setup.exe." (with a dot at the end).
    ps("""New-Item -ItemType Directory -Force C:\\FScanTest\\odd | Out-Null
[IO.File]::WriteAllText('C:\\FScanTest\\odd\\setup.exe', 'the harmless one')
[IO.File]::WriteAllBytes('\\\\?\\C:\\FScanTest\\odd\\setup.exe.', [Text.Encoding]::ASCII.GetBytes('FUSION-SCANNER-HARMLESS-TEST-MARKER-7f3a91c2'))
(Get-ChildItem C:\\FScanTest\\odd -Force | Measure-Object).Count""")
    many = [F + f"\\many\\file{i}.txt" for i in range(1, 41)] + [F + "\\sub\\deep\\marker.bin"]
    steps = [
        {"cmd": "import_paths", "args": {"paths": ["C:\\FScanTest\\odd"]}, "wait": "done", "timeout": 300},   # 0 scan 1
        {"cmd": "quarantine", "args": {"scan": 1, "id": 0}},                                                    # 1
        {"cmd": "import_paths", "args": {"paths": many}, "wait": "done", "timeout": 600},                       # 2 scan 2: 41 single files
        {"cmd": "settings_set", "args": {"clamav": False, "checks": False}},                                    # 3 so the files are done long before Defender is
        {"cmd": "import_paths", "args": {"paths": ["C:\\Windows\\System32"]}, "wait": "waiting", "timeout": 900},  # 4 scan 3
        {"cmd": "stop", "wait": "done", "timeout": 120},                                                        # 5
        {"cmd": "settings_set", "args": {"clamav": True, "checks": True}},                                      # 6
    ]
    r, ev, w = run(steps, fresh=True)
    d = dones(ev)
    s1 = d[0]["summary"]
    dot = [f for f in d[0]["files"] if f["name"] == "setup.exe."]
    plain = [f for f in d[0]["files"] if f["name"] == "setup.exe"]
    check("both look-alike files are scanned", s1["files"] == 2 and len(dot) == 1 and len(plain) == 1, [f["path"] for f in d[0]["files"]])
    check("the one with the dot is the threat", dot and dot[0]["verdict"] == "threat" and any(h["engine"] == "clamav" for h in dot[0]["hits"]), dot)
    check("the harmless one is not a threat", plain and plain[0]["verdict"] != "threat" and plain[0]["sha256"] != dot[0]["sha256"], plain)
    check("the threat is listed first and quarantined", d[0]["files"][0]["name"] == "setup.exe." and r[1]["ok"], r[1])
    left = ps("(Get-ChildItem C:\\FScanTest\\odd -Force | ForEach-Object { $_.Name }) -join '|'; Get-Content C:\\FScanTest\\odd\\setup.exe")
    check("quarantine removed the dotted file and left the harmless one", left.split() and left.splitlines()[0] == "setup.exe" and "the harmless one" in left, left)
    s2 = d[1]["summary"]
    check("41 files dropped one by one are all scanned", s2["files"] == 41 and s2["threats"] == 1, s2)
    check("every engine ran on the dropped files", all(s2["engines"][k]["state"] == "ok" for k in s2["engines"]), s2["engines"])
    print(f"   41 single files took {s2['seconds']:.1f}s")
    if w[4]["arrived"]:
        s3 = d[2]["summary"]
        cut = [k for k in ("defender", "yara") if s3["engines"][k]["state"] == "stopped"]
        check("Stop pressed while waiting for Defender or YARA is recorded as stopped", s3["stopped"] is True and len(cut) >= 1, s3)
        print("   cut short:", cut)
    else:
        check("the scan reached the waiting stage (needed for the late-Stop test)", False, w[4])
    left = ps("(Get-Process clamd,yara64,MpCmdRun -ErrorAction SilentlyContinue | Measure-Object).Count")
    check("no engine process is left", left.strip() == "0", left)
    ps("Remove-Item -LiteralPath '\\\\?\\C:\\FScanTest\\odd' -Recurse -Force")


STAGES = {"odd": stage_odd, "basic": stage_basic, "actions": stage_actions, "engines": stage_engines, "stop": stage_stop, "soak": stage_soak, "update": stage_update}

if __name__ == "__main__":
    want = sys.argv[1:] or ["basic", "actions", "engines", "stop", "update", "odd"]
    for s in want:
        print(f"== {s}", flush=True)
        try:
            STAGES[s]()
        except Exception as e:
            import traceback
            traceback.print_exc()
            check(f"stage {s} ran to the end", False, repr(e))
    bad = [n for n, ok in res if not ok]
    print(f"\n{len(res) - len(bad)} of {len(res)} passed" + ("" if not bad else "\nFAILED:\n  " + "\n  ".join(bad)))
    sys.exit(1 if bad else 0)
