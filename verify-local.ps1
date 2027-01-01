param(
  [string]$AdminDsn = $env:ARTEX_TEST_ADMIN_DSN,
  [string]$PgBin = $env:PGBIN,
  [string[]]$Package
)
$ErrorActionPreference = 'Stop'
if (-not $PgBin -and (Test-Path 'C:\Dev\Artex\.pg\pgsql\bin\psql.exe')) {
  $PgBin = 'C:\Dev\Artex\.pg\pgsql\bin'
}
# Never fall back to config.json: that is the app's role, and tests use their own.
if (-not $AdminDsn) {
  throw 'Set ARTEX_TEST_ADMIN_DSN (or pass -AdminDsn) to the test role, for example postgres://artex_test@127.0.0.1:5432/postgres with its password in pgpass.conf. setup-db-roles.ps1 creates that role.'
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
