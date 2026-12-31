param([string]$PgBin = $env:PGBIN)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not $PgBin -and (Test-Path 'C:\Dev\Artex\.pg\pgsql\bin\psql.exe')) {
  $PgBin = 'C:\Dev\Artex\.pg\pgsql\bin'
}
$psql = if ($PgBin) { Join-Path $PgBin 'psql.exe' } else { 'psql.exe' }
if (-not (Test-Path 'config.json')) { throw 'config.json not found (database connection settings)' }
$d = (Get-Content 'config.json' -Raw | ConvertFrom-Json).database

$secure = Read-Host 'Enter new ARTEX admin password (username ARTEX)' -AsSecurePassword
$pw = [System.Net.NetworkCredential]::new('', $secure).Password
$len = [Text.Encoding]::UTF8.GetByteCount($pw)
if ($len -lt 8 -or $len -gt 72) { throw 'Password must be 8-72 bytes (bcrypt limit)' }

# Pass both passwords through environment variables so they never enter argv/ps.
$env:PGPASSWORD = [string]$d.password
$env:ARTEX_RESET_NEWPASS = $pw
$sql = @'
\set ON_ERROR_STOP on
\getenv newpw ARTEX_RESET_NEWPASS
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO settings(key, value)
VALUES ('auth.password_hash', crypt(:'newpw', gen_salt('bf', 10)))
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
'@
$sql | & $psql -h $d.host -p $d.port -U $d.user -d $d.dbname -v ON_ERROR_STOP=1 -q
$code = $LASTEXITCODE
$pw = $null
Remove-Item Env:ARTEX_RESET_NEWPASS -ErrorAction SilentlyContinue
if ($code -ne 0) { throw 'Password reset failed; check database role and pgcrypto privileges' }
Write-Host 'ARTEX admin password reset. Log in with username ARTEX.'
