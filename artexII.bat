@echo off
rem Launch artexII without Docker.
rem Stops any previous artex.exe started from this folder (gracefully first),
rem ensures the local PostgreSQL on 127.0.0.1:5433 is running, then supervises
rem artex.exe in the foreground (Ctrl-C closes it). Extra arguments pass through.
rem   0    normal stop -> exit
rem   75   update/rollback requested -> relaunch immediately
rem   other crash -> back off and relaunch (1->2->4... up to 60s)
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "EXE=%~dp0artex.exe"
set "PGBIN=C:\Dev\Artex\.pg\pgsql\bin"
set "PGDATA=C:\Dev\Artex\.pg\data"
set "PGLOG=C:\Dev\Artex\.pg\pg2.log"

if not exist "%EXE%" (
	echo [artexII] executable not found: %EXE% 1>&2
	exit /b 1
)

echo [artexII] Stopping previous artex.exe from this folder...
powershell -NoProfile -Command "$me='%EXE%'; $ps=Get-Process artex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $me }; foreach($p in $ps){ $null=$p.CloseMainWindow() }; if($ps){ $ps | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue }; Get-Process artex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $me } | Stop-Process -Force"
ping -n 2 127.0.0.1 >nul

"%PGBIN%\pg_isready.exe" -h 127.0.0.1 -p 5433 -q >nul 2>&1
if not errorlevel 1 goto dbready

echo [artexII] Starting PostgreSQL on 127.0.0.1:5433...
"%PGBIN%\pg_ctl.exe" -D "%PGDATA%" -l "%PGLOG%" start
for /l %%i in (1,1,30) do (
	"%PGBIN%\pg_isready.exe" -h 127.0.0.1 -p 5433 -q >nul 2>&1
	if not errorlevel 1 goto dbready
	ping -n 2 127.0.0.1 >nul
)
echo [artexII] PostgreSQL did not become ready. Check %PGLOG% 1>&2
exit /b 1

:dbready
set "RESTART_CODE=75"
set "MAX_DELAY=60"
set "delay=1"

:loop
echo [artexII] PostgreSQL ready; launching http://127.0.0.1:8787
"%EXE%" -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 %*
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [artexII] exited normally
	exit /b 0
)
if "!code!"=="%RESTART_CODE%" (
	echo [artexII] restart requested (applying update or rollback)
	set "delay=1"
	goto loop
)
echo [artexII] exited abnormally (code=!code!), restarting in !delay!s 1>&2
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set "delay=%MAX_DELAY%"
goto loop
