# Runs INSIDE Windows Sandbox (started by SecurityGuard-VmTest.wsb). Never run this on a real PC.
# C:\SGHost    = out\vm-test from the host (read-only)
# C:\SGResults = out\vm-test\results on the host (writable: report + logs come back here)

$ErrorActionPreference = 'Continue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File "C:\SGHost\run-in-sandbox.ps1"'
    exit
}
if ($env:USERNAME -ne 'WDAGUtilityAccount') { Write-Host 'Not in Windows Sandbox - stopping.'; exit 3 }

$results = 'C:\SGResults'
New-Item -ItemType Directory -Force $results | Out-Null
Start-Transcript -Path (Join-Path $results 'transcript.txt') -Force | Out-Null

$testArgs = @('--this-is-a-disposable-vm', '--dist', 'C:\SGHost\dist', '--report', (Join-Path $results 'vm-test-report.txt'))
$old = 'C:\SGHost\old\SecurityGuard-Setup-0.9.0.exe'
if (Test-Path $old) { $testArgs += @('--old', $old) } else { Write-Host 'No 0.9.0 setup found: the upgrade step becomes a repair (build with -UpgradeTestBuild).' }

& 'C:\SGHost\SecurityGuard.VmTests.exe' @testArgs
$code = $LASTEXITCODE

# keep the program logs for review (they never contain PINs, codes or browsing data)
$logs = Join-Path $env:ProgramData 'SecurityGuard\logs'
if (Test-Path $logs) { Copy-Item $logs (Join-Path $results 'programdata-logs') -Recurse -Force }
Get-ChildItem $env:TEMP -Filter 'SecurityGuard*.log' -ErrorAction SilentlyContinue | Copy-Item -Destination $results -Force

Stop-Transcript | Out-Null
"exit code: $code" | Out-File (Join-Path $results 'exit-code.txt') -Encoding utf8
notepad.exe (Join-Path $results 'vm-test-report.txt')
