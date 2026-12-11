@echo off
rem Security Guard - build everything with the C# compiler built into Windows (.NET Framework 4.8).
rem Output: out\dist\SecurityGuard-Setup.exe (+ parent app, recovery and rescue tools).
rem Options: -SkipSimulation  -SkipTests  -UpgradeTestBuild  -SignCertThumbprint <sha1>
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0build\build.ps1" %*
set RC=%ERRORLEVEL%
if not "%RC%"=="0" echo BUILD FAILED (%RC%)
exit /b %RC%
