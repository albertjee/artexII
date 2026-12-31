param([string]$PgBin = $env:PGBIN)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-postgres.ps1')

if (-not $PgBin -and (Test-Path 'C:\Dev\Artex\.pg\pgsql\bin\psql.exe')) {
  $PgBin = 'C:\Dev\Artex\.pg\pgsql\bin'
}
$psql = if ($PgBin) { Join-Path $PgBin 'psql.exe' } else { (Get-Command psql.exe -CommandType Application).Source }
if (-not (Test-Path -LiteralPath $psql -PathType Leaf)) { throw 'psql.exe was not found' }

$uri = Get-ArtexPostgresUri (Join-Path $PSScriptRoot 'config.json')
if (-not $uri) { throw 'Configure the PostgreSQL connection before resetting the password' }
$connection = [UriBuilder]::new($uri)
$parts = $uri.UserInfo -split ':', 2
$connection.UserName = $parts[0]
$connection.Password = ''

$start = [Diagnostics.ProcessStartInfo]::new()
$start.FileName = $psql
$start.UseShellExecute = $false
$start.RedirectStandardInput = $true
if ($parts.Length -gt 1) {
  $start.EnvironmentVariables['PGPASSWORD'] = [Uri]::UnescapeDataString($parts[1])
}
$query = foreach ($item in $uri.Query.TrimStart('?') -split '&') {
  if (-not $item) { continue }
  $key, $value = $item -split '=', 2
  switch ([Uri]::UnescapeDataString($key)) {
    'password' { $start.EnvironmentVariables['PGPASSWORD'] = [Uri]::UnescapeDataString([string]$value) }
    'sslpassword' { throw 'Password reset cannot take an encrypted SSL key password through the connection URI' }
    default { $item }
  }
}
$connection.Query = $query -join '&'
$start.Arguments = '-X -w -q -v ON_ERROR_STOP=1 --dbname="' + $connection.Uri.AbsoluteUri + '"'

$secure = Read-Host 'Enter new ARTEX admin password (username ARTEX)' -AsSecurePassword
$pw = [System.Net.NetworkCredential]::new('', $secure).Password
$secure.Dispose()
if ($pw.Contains([char]0)) { throw 'Password cannot contain NUL' }
$bytes = [Text.Encoding]::UTF8.GetBytes($pw)
$pw = $null

try {
  if ($bytes.Length -lt 8 -or $bytes.Length -gt 72) { throw 'Password must be 8-72 bytes (bcrypt limit)' }
  # COPY transports the UTF-8 bytes as ASCII. SQL statements contain no password.
  $encodingGuard = ''
  if ($bytes | Where-Object { $_ -gt 127 } | Select-Object -First 1) {
    $encodingGuard = @'
DO $$ BEGIN
  IF current_setting('server_encoding') <> 'UTF8' THEN
    RAISE EXCEPTION 'A Unicode password requires a UTF-8 database';
  END IF;
END $$;
'@
  }
  $sql = @'
BEGIN;
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TEMP TABLE artex_reset_input(encoded text) ON COMMIT DROP;
COPY artex_reset_input FROM STDIN;
{0}
\.
{1}
INSERT INTO settings(key, value)
SELECT 'auth.password_hash', crypt(convert_from(decode(encoded, 'base64'), 'UTF8'), gen_salt('bf', 10))
FROM artex_reset_input
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
INSERT INTO settings(key, value) VALUES ('auth.session_version', gen_random_uuid()::text)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
COMMIT;
'@ -f [Convert]::ToBase64String($bytes), $encodingGuard

  $process = [Diagnostics.Process]::Start($start)
  try {
    $inputBytes = [Text.Encoding]::ASCII.GetBytes($sql + [Environment]::NewLine)
    try {
      $process.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
    } finally {
      [Array]::Clear($inputBytes, 0, $inputBytes.Length)
      $process.StandardInput.Close()
    }
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) { throw 'Password reset failed; check database role and pgcrypto privileges' }
  } finally {
    $process.Dispose()
  }
} finally {
  [Array]::Clear($bytes, 0, $bytes.Length)
  $sql = $null
}
Write-Host 'ARTEX admin password reset. Log in with username ARTEX.'
