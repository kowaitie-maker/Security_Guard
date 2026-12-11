@echo off
rem ======================================================================
rem  Security Guard - emergency rescue WITHOUT .NET / without the UI
rem  Removes ONLY the values listed in the ownership ledger written by
rem  Security Guard, plus its marked section of the hosts file.
rem  Run from an elevated Command Prompt (Run as administrator).
rem  Does not delete settings, the admin PIN or pairings. No reboot.
rem ======================================================================
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

net session >nul 2>&1
if errorlevel 1 (
  echo [!] Please run this file as administrator: right-click ^> Run as administrator.
  echo [!] شغّل الملف بصلاحيات المسؤول.
  exit /b 2
)

set "SGDATA=%ProgramData%\SecurityGuard"
set "LEDGER=%SGDATA%\secure\ledger.txt"
set "HOSTS=%SystemRoot%\System32\drivers\etc\hosts"
set "LOG=%SGDATA%\logs\rescue-cmd.log"
if not exist "%SGDATA%\logs" mkdir "%SGDATA%\logs" >nul 2>&1
if not exist "%SGDATA%\state" mkdir "%SGDATA%\state" >nul 2>&1

echo [%date% %time%] rescue.cmd started>>"%LOG%"

rem 1) keep the service from re-applying: rescue flag, then stop it (fail-open)
echo cmd-rescue %date% %time%>"%SGDATA%\state\rescue.flag"
sc stop SecurityGuardSvc >nul 2>&1
timeout /t 5 /nobreak >nul
taskkill /f /im SecurityGuard.Service.exe >nul 2>&1

rem 2) delete every value listed in the ledger (format: HIVE\key^|valueName)
set /a REMOVED=0
set /a FAILED=0
if exist "%LEDGER%" (
  for /f "usebackq tokens=1,* delims=|" %%A in ("%LEDGER%") do (
    reg query "%%A" /v "%%B" >nul 2>&1
    if not errorlevel 1 (
      reg delete "%%A" /v "%%B" /f >nul 2>&1
      if errorlevel 1 (
        set /a FAILED+=1
        echo   failed: %%A\%%B>>"%LOG%"
      ) else (
        set /a REMOVED+=1
        echo   removed: %%A\%%B>>"%LOG%"
      )
    )
  )
) else (
  echo   ledger not found: %LEDGER%>>"%LOG%"
)

rem 3) hosts: drop the marked SecurityGuard section (other lines are kept)
findstr /c:"SecurityGuard BEGIN" "%HOSTS%" >nul 2>&1
if not errorlevel 1 (
  copy /y "%HOSTS%" "%HOSTS%.sg-rescue-bak" >nul
  findstr /v /c:"SecurityGuard BEGIN" /c:"SecurityGuard END" /c:"#SG-managed" "%HOSTS%.sg-rescue-bak" >"%HOSTS%"
  ipconfig /flushdns >nul 2>&1
  echo   hosts section removed>>"%LOG%"
)

echo.
echo Removed values: %REMOVED%   Failed: %FAILED%
echo أُزيلت القيم: %REMOVED%   فشل: %FAILED%
echo.
echo Notes / ملاحظات:
echo  - Values of users who are signed out are removed by the service when they sign in.
echo  - The service was stopped (application blocking is off). Start it again from services.msc
echo    or with:  sc start SecurityGuardSvc  - it stays in rescue mode until an admin re-enables protection.
echo  - If Firefox website rules from another administrator stop working, re-save them in that tool.
echo Log: %LOG%
echo [%date% %time%] rescue.cmd done removed=%REMOVED% failed=%FAILED%>>"%LOG%"
endlocal
exit /b 0
