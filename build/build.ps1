# Security Guard - automatic build on Windows (no Visual Studio / SDK needed).
# Uses the C# compiler that ships with .NET Framework 4.8 (C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe).
#
#   build.cmd                      build everything, run unit tests + dry-run simulation, produce out\dist
#   build.cmd -SkipSimulation      skip the end-to-end dry-run simulation
#   build.cmd -SkipTests           skip unit tests and simulation (not recommended)
#   build.cmd -UpgradeTestBuild    also build an old 0.9.0 setup (out\upgrade-test) to test upgrading
#   build.cmd -SignCertThumbprint <sha1>   sign every exe with a code-signing certificate from the cert store (signtool needed)
#
# Nothing in this script changes the machine's policies: tests use in-memory registries, the simulation runs the
# service with --dry-run, a private data folder and a private pipe name.

param(
    [switch]$SkipTests,
    [switch]$SkipSimulation,
    [switch]$UpgradeTestBuild,
    [string]$SignCertThumbprint = ""
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path $csc)) { throw 'csc.exe from .NET Framework 4.x was not found. Install/enable .NET Framework 4.8.' }
$fw = Split-Path $csc
$wpf = Join-Path $fw 'WPF'

$out = Join-Path $root 'out'
$iconDir = Join-Path $out 'build'
$reports = Join-Path $out 'reports'
New-Item -ItemType Directory -Force $out, $iconDir, $reports | Out-Null

function Invoke-Csc {
    param([string]$What, [string[]]$CscArgs)
    Write-Host "== $What"
    & $csc /nologo /nowarn:1701,1702 @CscArgs
    if ($LASTEXITCODE -ne 0) { throw "compile failed: $What" }
}

function Get-Sources {
    param([string[]]$Folders)
    $list = @()
    foreach ($f in $Folders) { $list += Get-ChildItem -Path (Join-Path $root $f) -Filter *.cs -Recurse | ForEach-Object { $_.FullName } }
    $list += (Join-Path $root 'src\Shared\AssemblyInfo.cs')
    return $list
}

$refsCore = @('/r:System.dll', '/r:System.Core.dll', '/r:System.Web.Extensions.dll', '/r:System.Numerics.dll', '/r:System.Security.dll')
$refsUi = $refsCore + @('/r:System.Drawing.dll', '/r:System.Windows.Forms.dll', '/r:System.ServiceProcess.dll')
$refsSvc = $refsCore + @('/r:System.Management.dll', '/r:System.ServiceProcess.dll', '/r:System.Drawing.dll', '/r:System.Xml.dll', '/r:System.Xml.Linq.dll', '/r:System.DirectoryServices.dll')
$refsUia = @("/r:$wpf\UIAutomationClient.dll", "/r:$wpf\UIAutomationTypes.dll", "/r:$wpf\WindowsBase.dll")
$adminManifest = '/win32manifest:' + (Join-Path $root 'build\admin.manifest')
$userManifest = '/win32manifest:' + (Join-Path $root 'build\user.manifest')
$icoApp = Join-Path $iconDir 'SecurityGuard.ico'
$icoParent = Join-Path $iconDir 'SecurityGuard-Parent.ico'
$icoPaused = Join-Path $iconDir 'SecurityGuard-Paused.ico'
$icoRescue = Join-Path $iconDir 'SecurityGuard-Rescue.ico'

# ---------------------------------------------------------------- icons
Invoke-Csc 'IconGen' @('/target:exe', "/out:$iconDir\IconGen.exe", '/r:System.Drawing.dll', (Join-Path $root 'build\IconGen.cs'))
& "$iconDir\IconGen.exe" $iconDir
if ($LASTEXITCODE -ne 0) { throw 'icon generation failed' }

function Sign-Files {
    param([string[]]$Files)
    if (-not $SignCertThumbprint) { return }
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.FullName -like '*x64*' } | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found (install the Windows SDK) - cannot sign.' }
    foreach ($f in $Files) {
        & $signtool.FullName sign /sha1 $SignCertThumbprint /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $f
        if ($LASTEXITCODE -ne 0) { throw "signing failed: $f" }
    }
}

# ---------------------------------------------------------------- binaries
function Build-Binaries {
    param([string]$Bin, [string[]]$Defines)
    New-Item -ItemType Directory -Force $Bin | Out-Null
    $common = @('/platform:anycpu', '/optimize+') + $Defines
    $coreEngine = Get-Sources @('src\Common', 'src\Engine')

    Invoke-Csc 'SecurityGuard.Service.exe' ($common + @('/target:exe', "/out:$Bin\SecurityGuard.Service.exe", "/win32icon:$icoApp") + $refsSvc + $coreEngine + (Get-ChildItem (Join-Path $root 'src\Service') -Filter *.cs -Recurse | ForEach-Object { $_.FullName }))

    $ui = Get-Sources @('src\Common', 'src\Engine', 'src\UI')
    Invoke-Csc 'SecurityGuard.exe' ($common + @('/target:winexe', "/out:$Bin\SecurityGuard.exe", $userManifest, "/win32icon:$icoApp", "/resource:$icoApp,SecurityGuard.app.ico", "/resource:$icoPaused,SecurityGuard.paused.ico", "/resource:$icoRescue,SecurityGuard.rescue.ico") + $refsUi + $refsUia + $ui + (Get-ChildItem (Join-Path $root 'src\App') -Filter *.cs | ForEach-Object { $_.FullName }))

    Invoke-Csc 'SecurityGuard-Parent.exe' ($common + @('/target:winexe', "/out:$Bin\SecurityGuard-Parent.exe", $userManifest, "/win32icon:$icoParent", "/resource:$icoParent,SecurityGuard.app.ico") + $refsUi + $ui + (Get-ChildItem (Join-Path $root 'src\Parent') -Filter *.cs | ForEach-Object { $_.FullName }))

    $tools = Get-Sources @('src\Common', 'src\Engine', 'src\UI', 'src\Tools')
    Invoke-Csc 'SecurityGuard-Recovery.exe' ($common + @('/target:winexe', "/out:$Bin\SecurityGuard-Recovery.exe", $adminManifest, "/win32icon:$icoApp", "/resource:$icoApp,SecurityGuard.app.ico") + $refsUi + $tools + (Get-ChildItem (Join-Path $root 'src\Recovery') -Filter *.cs | ForEach-Object { $_.FullName }))
    Invoke-Csc 'SecurityGuard-Rescue.exe' ($common + @('/target:winexe', "/out:$Bin\SecurityGuard-Rescue.exe", $adminManifest, "/win32icon:$icoRescue", "/resource:$icoRescue,SecurityGuard.app.ico") + $refsUi + $tools + (Get-ChildItem (Join-Path $root 'src\Rescue') -Filter *.cs | ForEach-Object { $_.FullName }))
    Copy-Item (Join-Path $root 'src\Rescue\SecurityGuard-Rescue.cmd') $Bin -Force
    Sign-Files (Get-ChildItem $Bin -Filter *.exe | ForEach-Object { $_.FullName })
}

function Build-Setup {
    param([string]$Bin, [string]$WorkDir, [string]$SetupOut, [string[]]$Defines)
    $payload = Join-Path $WorkDir 'payload'
    if (Test-Path $payload) { Remove-Item -Recurse -Force $payload }
    New-Item -ItemType Directory -Force $payload, (Join-Path $payload 'docs') | Out-Null
    foreach ($f in 'SecurityGuard.Service.exe', 'SecurityGuard.exe', 'SecurityGuard-Parent.exe', 'SecurityGuard-Recovery.exe', 'SecurityGuard-Rescue.exe', 'SecurityGuard-Rescue.cmd') {
        Copy-Item (Join-Path $Bin $f) $payload -Force
    }
    foreach ($d in 'guide-ar.html') {
        $p = Join-Path $root "docs\$d"
        if (Test-Path $p) { Copy-Item $p (Join-Path $payload 'docs') -Force }
    }
    $zip = Join-Path $WorkDir 'payload.zip'
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($payload, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)

    $common = @('/platform:anycpu', '/optimize+') + $Defines
    $src = (Get-Sources @('src\Common', 'src\Engine', 'src\UI', 'src\Tools')) + (Get-ChildItem (Join-Path $root 'src\Setup') -Filter *.cs | ForEach-Object { $_.FullName })
    Invoke-Csc (Split-Path -Leaf $SetupOut) ($common + @('/target:winexe', "/out:$SetupOut", $userManifest, "/win32icon:$icoApp", "/resource:$icoApp,SecurityGuard.app.ico", "/resource:$zip,SecurityGuard.payload.zip", '/r:System.IO.Compression.dll', '/r:System.IO.Compression.FileSystem.dll') + $refsUi + $src)
    Sign-Files @($SetupOut)
}

$bin = Join-Path $out 'bin'
Build-Binaries $bin @()

# ---------------------------------------------------------------- tests (automated, in-memory registry)
if (-not $SkipTests) {
    $testOut = Join-Path $out 'test'
    New-Item -ItemType Directory -Force $testOut | Out-Null
    $testSrc = (Get-Sources @('src\Common', 'src\Engine')) + (Get-ChildItem (Join-Path $root 'tests') -Filter *.cs | ForEach-Object { $_.FullName })
    Invoke-Csc 'unit tests' (@('/target:exe', '/platform:anycpu', '/optimize+', "/out:$testOut\SecurityGuard.Tests.exe") + $refsCore + $testSrc)
    Write-Host '== running unit tests'
    & "$testOut\SecurityGuard.Tests.exe" | Tee-Object -FilePath (Join-Path $reports 'unit-tests.txt')
    if ($LASTEXITCODE -ne 0) { throw 'unit tests failed - see out\reports\unit-tests.txt' }

    if (-not $SkipSimulation) {
        $simSrc = (Get-Sources @('src\Common', 'src\Engine')) + (Get-ChildItem (Join-Path $root 'tests\Simulation') -Filter *.cs | ForEach-Object { $_.FullName })
        Invoke-Csc 'dry-run simulation' (@('/target:exe', '/platform:anycpu', '/optimize+', "/out:$testOut\SecurityGuard.Simulation.exe") + $refsCore + $simSrc)
        Write-Host '== running dry-run simulation against the real service exe (no machine policy is changed)'
        & "$testOut\SecurityGuard.Simulation.exe" "$bin\SecurityGuard.Service.exe" (Join-Path $reports 'simulation-report.txt')
        if ($LASTEXITCODE -ne 0) { throw 'simulation failed - see out\reports\simulation-report.txt' }
    }
}

# ---------------------------------------------------------------- setup + distribution folder
$dist = Join-Path $out 'dist'
if (Test-Path $dist) { Remove-Item -Recurse -Force $dist }
New-Item -ItemType Directory -Force $dist | Out-Null
Build-Setup $bin $out (Join-Path $dist 'SecurityGuard-Setup.exe') @()
foreach ($f in 'SecurityGuard-Parent.exe', 'SecurityGuard-Recovery.exe', 'SecurityGuard-Rescue.exe', 'SecurityGuard-Rescue.cmd') { Copy-Item (Join-Path $bin $f) $dist -Force }
if (Test-Path (Join-Path $root 'docs\guide-ar.html')) { Copy-Item (Join-Path $root 'docs\guide-ar.html') $dist -Force }

if ($UpgradeTestBuild) {
    $old = Join-Path $out 'upgrade-test'
    $oldBin = Join-Path $old 'bin'
    Build-Binaries $oldBin @('/define:SG_OLD_VERSION_FOR_UPGRADE_TEST')
    Build-Setup $oldBin $old (Join-Path $old 'SecurityGuard-Setup-0.9.0.exe') @('/define:SG_OLD_VERSION_FOR_UPGRADE_TEST')
}

$sums = Get-ChildItem $dist -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' } | ForEach-Object { (Get-FileHash $_.FullName -Algorithm SHA256).Hash + '  ' + $_.Name }
$sums | Set-Content -Path (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII

# ---------------------------------------------------------------- check what the setup really carries (reads resources only, runs nothing)
Write-Host '== checking the payload embedded in SecurityGuard-Setup.exe'
Add-Type -AssemblyName System.IO.Compression
$setupAsm = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $dist 'SecurityGuard-Setup.exe')))
$check = @()
$resNames = $setupAsm.GetManifestResourceNames()
$check += ('icon embedded as resource (no file extraction, works from UNC): ' + ($resNames -contains 'SecurityGuard.app.ico'))
$zipStream = $setupAsm.GetManifestResourceStream('SecurityGuard.payload.zip')
if ($null -eq $zipStream) { throw 'payload resource missing in SecurityGuard-Setup.exe' }
$archive = New-Object System.IO.Compression.ZipArchive($zipStream, [System.IO.Compression.ZipArchiveMode]::Read)
$entries = @($archive.Entries | ForEach-Object { $_.FullName.Replace('/', '\') })
$required = @('SecurityGuard.Service.exe', 'SecurityGuard.exe', 'SecurityGuard-Parent.exe', 'SecurityGuard-Recovery.exe', 'SecurityGuard-Rescue.exe', 'SecurityGuard-Rescue.cmd', 'docs\guide-ar.html')
$missing = @($required | Where-Object { $entries -notcontains $_ })
foreach ($e in $archive.Entries) {
    $name = $e.FullName.Replace('/', '\')
    $src = if ($name -like 'docs\*') { Join-Path $root $name } else { Join-Path $bin $name }
    $same = $false
    if (Test-Path $src) {
        $ms = New-Object IO.MemoryStream; $s = $e.Open(); $s.CopyTo($ms); $s.Dispose()
        $h1 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($ms.ToArray()))
        $h2 = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes($src)))
        $same = ($h1 -eq $h2)
    }
    $check += ('payload ' + $name + ' (' + $e.Length + ' bytes) identical to the built file: ' + $same)
    if (-not $same) { $missing += "$name (differs)" }
}
$archive.Dispose()
$check += ('missing or different: ' + ($(if ($missing.Count) { $missing -join ', ' } else { 'none' })))
$check | Set-Content -Path (Join-Path $reports 'setup-payload-check.txt') -Encoding UTF8
$check | ForEach-Object { Write-Host "   $_" }
if ($missing.Count -gt 0 -or -not ($resNames -contains 'SecurityGuard.app.ico')) { throw 'setup payload check failed - see out\reports\setup-payload-check.txt' }

# ---------------------------------------------------------------- kit for the REAL integration test (Windows Sandbox / disposable VM only; NOT run here)
$kit = Join-Path $out 'vm-test'
if (Test-Path $kit) { Remove-Item -Recurse -Force $kit }
New-Item -ItemType Directory -Force $kit, (Join-Path $kit 'results') | Out-Null
$vmSrc = (Get-ChildItem (Join-Path $root 'src\Common') -Filter *.cs -Recurse | ForEach-Object { $_.FullName }) + (Join-Path $root 'tests\Integration\VmIntegrationTests.cs')
Invoke-Csc 'SecurityGuard.VmTests.exe (not run during the build)' (@('/target:exe', '/platform:anycpu', '/optimize+', "/out:$kit\SecurityGuard.VmTests.exe", '/r:System.ServiceProcess.dll') + $refsCore + $vmSrc)
Copy-Item $dist (Join-Path $kit 'dist') -Recurse -Force
if ($UpgradeTestBuild) {
    New-Item -ItemType Directory -Force (Join-Path $kit 'old') | Out-Null
    Copy-Item (Join-Path $out 'upgrade-test\SecurityGuard-Setup-0.9.0.exe') (Join-Path $kit 'old') -Force
}
Copy-Item (Join-Path $root 'tests\Integration\run-in-sandbox.ps1'), (Join-Path $root 'tests\Integration\run-in-vm.cmd') $kit -Force
$wsb = @"
<Configuration>
  <Networking>Disable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$kit</HostFolder>
      <SandboxFolder>C:\SGHost</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$(Join-Path $kit 'results')</HostFolder>
      <SandboxFolder>C:\SGResults</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\SGHost\run-in-sandbox.ps1</Command>
  </LogonCommand>
</Configuration>
"@
$wsb | Set-Content -Path (Join-Path $kit 'SecurityGuard-VmTest.wsb') -Encoding UTF8
Write-Host ''
Write-Host '== done. Output:'
Get-ChildItem $dist | Format-Table Name, Length -AutoSize | Out-String | Write-Host
Write-Host 'Real install/upgrade/uninstall test kit (NOT run by the build): out\vm-test - run it only in Windows Sandbox or a disposable VM (docs\TEST-REPORT.md).'
if (-not $SignCertThumbprint) { Write-Host 'Note: the files are NOT code-signed. Windows SmartScreen may warn on first run (see docs\CODE-SIGNING.md).' }
