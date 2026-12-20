# Test files for Fusion Scanner on the Windows test machine. Nothing here is real malware:
# "marker.bin" is a harmless file that a test-only ClamAV signature names.
param([switch]$Remove)
$root = 'C:\FScanTest\files'
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
if ($Remove) { 'removed'; exit }
New-Item -ItemType Directory -Force "$root\sub\deep", "$root\many", "$root\unicode" | Out-Null
[IO.File]::WriteAllText("$root\notes.txt", "hello from the test`r`n")
[IO.File]::WriteAllText("$root\sub\report.pdf", "%PDF-1.7 not much of a pdf")
[IO.File]::WriteAllBytes("$root\sub\invoice.pdf", [byte[]](0x4D,0x5A,0x90,0x00) + [Text.Encoding]::ASCII.GetBytes(" a program wearing a pdf name"))
[IO.File]::WriteAllText("$root\sub\deep\run me.ps1", "Write-Host 'hi'")
$marker = [Text.Encoding]::ASCII.GetBytes("FUSION-SCANNER-HARMLESS-TEST-MARKER-7f3a91c2")
[IO.File]::WriteAllBytes("$root\sub\deep\marker.bin", $marker)
[IO.File]::WriteAllBytes("$root\unicode\m" + [char]0x00E4 + "rker " + [char]0x65E5 + [char]0x672C + ".bin", $marker)
Copy-Item C:\Windows\System32\notepad.exe "$root\notepad.exe"
1..40 | ForEach-Object { [IO.File]::WriteAllText("$root\many\file$_.txt", "file number $_") }
# The test-only signature: this exact file, by its MD5 and size.
$md5 = ([BitConverter]::ToString([Security.Cryptography.MD5]::Create().ComputeHash($marker)) -replace '-', '').ToLower()
$db = 'C:\FScanTest\app\engines\clamav\database'
if (Test-Path $db) { [IO.File]::WriteAllText("$db\fusiontest.hdb", "${md5}:$($marker.Length):Fusion.Test.Marker`n") }
"files " + (Get-ChildItem $root -Recurse -File).Count
'SENTINEL'
