@echo off
rem Runs the REAL integration test inside a DISPOSABLE virtual machine (Hyper-V / VirtualBox / VMware)
rem that has a snapshot to roll back to. Never run it on a real PC.
rem Copy the whole out\vm-test folder into the VM, then run this file "as administrator".
setlocal
net session >nul 2>&1
if errorlevel 1 (
  echo Run this file as administrator.
  exit /b 2
)
echo This INSTALLS and UNINSTALLS Security Guard and changes browser policies and the hosts file of THIS machine.
set /p OK=Type YES if this is a disposable VM with a snapshot:
if /i not "%OK%"=="YES" exit /b 3
set SG_DISPOSABLE_VM=1
set "HERE=%~dp0"
set "OLD="
if exist "%HERE%old\SecurityGuard-Setup-0.9.0.exe" set OLD=--old "%HERE%old\SecurityGuard-Setup-0.9.0.exe"
if not exist "%HERE%results" mkdir "%HERE%results"
"%HERE%SecurityGuard.VmTests.exe" --this-is-a-disposable-vm --dist "%HERE%dist" %OLD% --report "%HERE%results\vm-test-report.txt"
echo exit code %errorlevel%
pause
