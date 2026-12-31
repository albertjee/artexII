param(
  [string]$AdminDsn = $env:ARTEX_TEST_ADMIN_DSN,
  [string]$PgBin = $env:PGBIN,
  [string[]]$Package
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-postgres.ps1')

if (-not $PgBin -and (Test-Path 'C:\Dev\Artex\.pg\pgsql\bin\psql.exe')) {
  $PgBin = 'C:\Dev\Artex\.pg\pgsql\bin'
}
if (-not $AdminDsn) {
  $configured = Get-ArtexPostgresUri (Join-Path $PSScriptRoot 'config.json')
  if (-not $configured) { throw 'Pass -AdminDsn or configure PostgreSQL' }
  $admin = [UriBuilder]::new($configured)
  $admin.Path = '/postgres'
  $admin.Query = ($configured.Query.TrimStart('?') -split '&' | Where-Object {
    [Uri]::UnescapeDataString(($_ -split '=', 2)[0]) -ne 'dbname'
  }) -join '&'
  $AdminDsn = $admin.Uri.AbsoluteUri
}

$previous = @{}
foreach ($name in 'PGBIN','ARTEX_TEST_ADMIN_DSN','NORMA_RIPGREP_NO_INSTALL','PYTHONUTF8') {
  $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location $PSScriptRoot
try {
  if ($PgBin) { $env:PGBIN = $PgBin }
  $env:ARTEX_TEST_ADMIN_DSN = $AdminDsn
  $env:NORMA_RIPGREP_NO_INSTALL = '1'
  $env:PYTHONUTF8 = '1'
  $testArgs = @()
  foreach ($item in $Package) { $testArgs += @('--package', $item) }

  if (-not $Package) {
    go vet ./...
    if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
    go test ./internal/englishguard/...
    if ($LASTEXITCODE -ne 0) { throw 'englishguard failed' }
  }
  python ci/go-tests-isolated.py @testArgs
  if ($LASTEXITCODE -ne 0) { throw 'isolated Go tests failed' }
} finally {
  Pop-Location
  foreach ($name in $previous.Keys) {
    [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
  }
}
