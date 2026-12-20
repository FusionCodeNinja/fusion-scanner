# Runs the real Fusion Scanner backend behind its test web bridge, and Google
# Chrome 156 (the same engine family as WebView2 157; the Edge on this box is version 86) headless on its page, until C:\FScanTest\cmd-close.txt appears.
$env:FSCAN_TEST_DATA = 'C:\FScanTest\data'
$env:FSCAN_TEST_FOLDER = 'C:\FScanTest\files'
$env:FSCAN_TEST_PICK = 'C:\FScanTest\files\notes.txt'
Remove-Item C:\FScanTest\cmd-close.txt -ErrorAction SilentlyContinue
$app = Start-Process C:\FScanTest\app\FusionScanner.exe -ArgumentList '--serve','9346' -PassThru
$ud = 'C:\FScanTest\edgeprofile'
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
$edge = Start-Process 'C:\Program Files\Google\Chrome\Application\chrome.exe' -ArgumentList '--headless=new','--remote-debugging-port=9345',"--user-data-dir=$ud",'--no-first-run','--window-size=1200,800','http://127.0.0.1:9346/' -PassThru
"app $($app.Id) edge $($edge.Id)"
while (-not (Test-Path C:\FScanTest\cmd-close.txt)) { Start-Sleep -Milliseconds 500 }
try { Invoke-WebRequest http://127.0.0.1:9346/quit -Method POST -UseBasicParsing -TimeoutSec 5 | Out-Null } catch {}
Start-Sleep 1
foreach ($p in @($edge, $app)) { if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force } }
Start-Sleep 2
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item C:\FScanTest\cmd-close.txt -ErrorAction SilentlyContinue
'closed'
