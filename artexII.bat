@echo off
rem Launch the Windows executable and supervise its exit codes.
setlocal DisableDelayedExpansion
cd /d "%~dp0" || exit /b 1
set "ARTEX_EXE=%~dp0artex.exe"
set "ARTEX_ROOT=%~dp0"
if not exist "%ARTEX_EXE%" goto missingexe

if not defined PGBIN if exist "%~dp0.pg\pgsql\bin\pg_isready.exe" set "PGBIN=%~dp0.pg\pgsql\bin"
if not defined PGBIN if exist "C:\Dev\Artex\.pg\pgsql\bin\pg_isready.exe" set "PGBIN=C:\Dev\Artex\.pg\pgsql\bin"
if not defined PGDATA if exist "%~dp0.pg\data\PG_VERSION" set "PGDATA=%~dp0.pg\data"
if not defined PGDATA if "%PGBIN%"=="C:\Dev\Artex\.pg\pgsql\bin" if exist "C:\Dev\Artex\.pg\data\PG_VERSION" set "PGDATA=C:\Dev\Artex\.pg\data"
if not defined PGLOG if defined PGDATA set "PGLOG=%PGDATA%\artex-postgres.log"
set "PGREADY_EXE=pg_isready.exe"
set "PGCTL_EXE=pg_ctl.exe"
if defined PGBIN set "PGREADY_EXE=%PGBIN%\pg_isready.exe"
if defined PGBIN set "PGCTL_EXE=%PGBIN%\pg_ctl.exe"

set "READYHOST="
set "READYPORT="
for /f "tokens=1,2 delims=|" %%H in ('powershell -NoProfile -Command "$ErrorActionPreference='Stop'; . (Join-Path $env:ARTEX_ROOT 'windows-postgres.ps1'); Get-ArtexPostgresEndpoint (Join-Path $env:ARTEX_ROOT 'config.json')"') do (
    set "READYHOST=%%H"
    set "READYPORT=%%I"
)
if not defined READYPORT exit /b 1

echo [artexII] Stopping previous artex.exe from this folder...
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $previous=Get-Process artex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $env:ARTEX_EXE }; foreach($p in $previous){ $null=$p.CloseMainWindow() }; if($previous){ $previous | Wait-Process -Timeout 5 -ErrorAction SilentlyContinue }; Get-Process artex -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $env:ARTEX_EXE } | Stop-Process -Force; exit 0"
if errorlevel 1 exit /b 1

if "%READYHOST%"=="defer" goto dbready
"%PGREADY_EXE%" -h "%READYHOST%" -p "%READYPORT%" -q >nul 2>&1
if not errorlevel 1 goto dbready

if not defined PGDATA goto dbfailed
if /i "%READYHOST%"=="localhost" goto dbstart
if "%READYHOST%"=="127.0.0.1" goto dbstart
if "%READYHOST%"=="::1" goto dbstart
goto dbfailed

:dbstart
echo [artexII] Starting PostgreSQL on "%READYHOST%:%READYPORT%"...
"%PGCTL_EXE%" -D "%PGDATA%" -l "%PGLOG%" -o "-h %READYHOST% -p %READYPORT%" start
if errorlevel 1 goto dbfailed
for /l %%i in (1,1,30) do (
    "%PGREADY_EXE%" -h "%READYHOST%" -p "%READYPORT%" -q >nul 2>&1
    if not errorlevel 1 goto dbready
    ping -n 2 127.0.0.1 >nul
)
:dbfailed
echo [artexII] PostgreSQL unavailable at "%READYHOST%:%READYPORT%". Check PGBIN, PGDATA, or PGLOG. 1>&2
exit /b 1

:missingexe
echo [artexII] Executable missing: "%ARTEX_EXE%" 1>&2
exit /b 1

:dbready
set "delay=1"

:loop
echo [artexII] Launching http://127.0.0.1:8787
"%ARTEX_EXE%" -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 %*
set "code=%ERRORLEVEL%"
if "%code%"=="0" exit /b 0
if "%code%"=="75" goto restart
if "%code%"=="-1073741510" exit /b %code%

echo [artexII] Exited with code %code%, restarting in %delay%s. 1>&2
set /a pings=delay+1
ping -n %pings% 127.0.0.1 >nul
set /a delay=delay*2
if %delay% gtr 60 set "delay=60"
goto loop

:restart
echo [artexII] Restart requested...
set "delay=1"
goto loop
