param(
  [string]$AdminDsn = $env:ARTEX_TEST_ADMIN_DSN,
  [string]$PgBin = $env:PGBIN
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

if (-not $PgBin -and (Test-Path 'C:\Dev\Artex\.pg\pgsql\bin\psql.exe')) {
  $PgBin = 'C:\Dev\Artex\.pg\pgsql\bin'
}
if ($PgBin) { $env:PGBIN = $PgBin }

if (-not $AdminDsn) {
  if (-not (Test-Path 'config.json')) { throw 'Pass -AdminDsn or create config.json with database fields' }
  $d = (Get-Content 'config.json' -Raw | ConvertFrom-Json).database
  $AdminDsn = "postgres://$($d.user):$($d.password)@$($d.host):$($d.port)/postgres?sslmode=$($d.sslmode)"
}
$env:ARTEX_TEST_ADMIN_DSN = $AdminDsn
$env:NORMA_RIPGREP_NO_INSTALL = '1'

go vet ./...
if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
go test ./internal/englishguard/...
if ($LASTEXITCODE -ne 0) { throw 'englishguard failed' }
python ci/go-tests-isolated.py
if ($LASTEXITCODE -ne 0) { throw 'isolated Go tests failed' }
