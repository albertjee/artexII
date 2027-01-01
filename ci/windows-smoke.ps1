param([switch]$UseInstalledWebDependencies)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$root = Join-Path ([IO.Path]::GetTempPath()) ('artex-win-smoke-' + [guid]::NewGuid().ToString('N'))
$cluster = Join-Path $root 'postgres'
$bin = $env:PGBIN
if (-not $bin) {
  $bin = 'C:\Program Files\PostgreSQL\17\bin'
}
$pgCtl = Join-Path $bin 'pg_ctl.exe'
$psql = Join-Path $bin 'psql.exe'
$previous = @{}
# Model credentials are cleared for the run so the smoke test never calls a provider.
$modelVariables = 'ANTHROPIC_API_KEY','OPENAI_API_KEY','GEMINI_API_KEY','GOOGLE_API_KEY','ARTEX_LLM_PROVIDER','ARTEX_LLM_BASE_URL','ARTEX_LLM_MODEL'
foreach ($name in @('PGBIN','PGDATA','ARTEX_CONFIG','ARTEX_TEST_ADMIN_DSN','ARTEX_PG_DSN','NORMA_RIPGREP_NO_INSTALL','PYTHONUTF8','NEXT_TELEMETRY_DISABLED','PGCTL_EXE','PGLOG','READYHOST','READYPORT') + $modelVariables) {
  $previous[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

function Assert-Native([string]$Step) {
  if ($LASTEXITCODE -ne 0) { throw "$Step failed (exit $LASTEXITCODE)" }
}

New-Item -ItemType Directory -Path $root | Out-Null
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()
$started = $false

Push-Location $repo
try {
  $env:PGBIN = $bin
  # A failed database start must say why. The function exits, so it runs in a child.
  $env:PGCTL_EXE = $pgCtl
  $env:PGDATA = Join-Path $root 'missing'
  $env:PGLOG = Join-Path $root 'missing.log'
  $env:READYHOST = '127.0.0.1'
  $env:READYPORT = $port
  $ErrorActionPreference = 'Continue' # Windows PowerShell treats redirected stderr as an error
  $output = (powershell -NoProfile -ExecutionPolicy Bypass -Command '. .\windows-postgres.ps1; Start-ArtexPostgres' 2>&1 |
    ForEach-Object { "$_" }) -join "`n"
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -eq 0 -or $output -notmatch 'does not exist') { throw "Failed PostgreSQL start was not reported (exit $code)" }

  # The launcher must only ever see the disposable cluster and this environment.
  $env:PGDATA = $cluster
  Remove-Item Env:ARTEX_CONFIG -ErrorAction SilentlyContinue
  foreach ($name in $modelVariables) { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
  $env:PYTHONUTF8 = '1'
  $env:NORMA_RIPGREP_NO_INSTALL = '1'
  $env:NEXT_TELEMETRY_DISABLED = '1'
  $env:ARTEX_TEST_ADMIN_DSN = "postgres://qa@127.0.0.1:$port/postgres?sslmode=disable"

  & (Join-Path $bin 'initdb.exe') -D $cluster -U qa --encoding=UTF8 --locale=C --auth=trust
  Assert-Native 'Initialize disposable PostgreSQL'
  & $pgCtl -D $cluster -l (Join-Path $root 'postgres.log') -o "-h 127.0.0.1 -p $port" -w start
  Assert-Native 'Start disposable PostgreSQL'
  $started = $true

  go test -count=1 ./cmd/artex ./internal/toolguard -run '^TestWindows(DataLease|ToolJob)'
  Assert-Native 'Windows process and instance tests'
  go test -count=1 ./internal/toolenv
  Assert-Native 'Tool environment tests'
  go test -count=1 ./intercept -run '^TestWindowsReview'
  Assert-Native 'Windows approval review tests'
  # These need no database; the package setup must still not find another one.
  $env:ARTEX_PG_DSN = "postgres://qa@127.0.0.1:$port/postgres?sslmode=disable"
  go test -count=1 ./agent ./server -run '^Test(BashEnvPutsDotEnvVariablesLowest|ProviderUsesEndpointWithheldFromTools|SavedKeyAllowedForEndpoint)$'
  Assert-Native 'Environment handling tests'
  $required = @(
    'TestFreshRerunCommitsHistoryWithAdmission',
    'TestRecoverRerunTranscriptsOnBothSidesOfCommit',
    'TestAdminRotationAndStreamScope',
    'TestBackupExportRestoreRoundTrip',
    'TestPortableAndEncryptedBackupCredentials',
    'TestFindingTrafficAPIAndExport',
    'TestEvidenceBindingLifecycle',
    'TestExecPython',
    'TestStdioMCPCloseStopsShimDescendants'
  )
  $cases = '^(' + ($required -join '|') + ')$'
  python ci/go-tests-isolated.py --package ./server --package ./evidence --test $cases --output artifacts/windows-go-tests
  Assert-Native 'Focused isolated backend tests'
  $results = Get-Content 'artifacts/windows-go-tests/summary.json' -Raw | ConvertFrom-Json
  $passed = @($results.passed | ForEach-Object { ($_ -split '/')[-1] })
  foreach ($test in $required) {
    if ($test -notin $passed) { throw "Required Windows test did not run successfully: $test" }
  }
  if ($results.skipped_subtests.Count -gt 0) { throw 'A required Windows backend test skipped' }

  & $psql -X -q --dbname $env:ARTEX_TEST_ADMIN_DSN -v ON_ERROR_STOP=1 -c 'CREATE DATABASE artex_windows_reset' -c 'CREATE DATABASE artex_windows_e2e'
  Assert-Native 'Create smoke databases'
  $env:ARTEX_PG_DSN = "postgres://qa@127.0.0.1:$port/artex_windows_reset?sslmode=disable"
  & $psql -X -q --dbname $env:ARTEX_PG_DSN -v ON_ERROR_STOP=1 -c 'CREATE TABLE settings(key text PRIMARY KEY, value text, updated_at timestamptz DEFAULT now())'
  Assert-Native 'Initialize reset fixture'
  $sample = 'Windows-fixture-' + [char]0x00e9 + "!'"
  function Read-Host {
    param([string]$Prompt, [switch]$AsSecurePassword)
    ConvertTo-SecureString $sample -AsPlainText -Force
  }
  & (Join-Path $repo 'reset-password.ps1') -PgBin $bin
  $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($sample))
  $matches = & $psql -X -qAt --dbname $env:ARTEX_PG_DSN -v ON_ERROR_STOP=1 -c "SELECT value = crypt(convert_from(decode('$encoded','base64'),'UTF8'),value) FROM settings WHERE key='auth.password_hash'"
  Assert-Native 'Verify Windows password reset'
  if ($matches -ne 't') { throw 'Windows reset produced an unexpected password hash' }

  Push-Location 'web'
  try {
    if (-not $UseInstalledWebDependencies) {
      npm.cmd ci --ignore-scripts --no-audit
      Assert-Native 'Install locked web dependencies'
    }
    npm.cmd run build:static
    Assert-Native 'Build static UI on Windows'
  } finally { Pop-Location }

  $distribution = Join-Path $repo 'server\webui\dist'
  New-Item -ItemType Directory -Path $distribution -Force | Out-Null
  Get-ChildItem -LiteralPath 'web\out' -Force | Copy-Item -Destination $distribution -Recurse -Force
  if (-not (Test-Path -LiteralPath (Join-Path $distribution 'index.html'))) { throw 'Static UI export root missing' }
  $runtime = Join-Path $root "runtime ! ' fixture"
  New-Item -ItemType Directory -Path $runtime | Out-Null
  $executable = Join-Path $runtime 'artex.exe'
  go build -trimpath -buildvcs=false -tags embedui -o $executable ./cmd/artex
  Assert-Native 'Build Windows executable with embedded UI'
  Copy-Item -LiteralPath artexII.bat,windows-postgres.ps1 -Destination $runtime
  $env:ARTEX_PG_DSN = "postgres://qa@127.0.0.1:$port/artex_windows_e2e?sslmode=disable"
  python ci/e2e_binary.py $executable --windows-launcher
  Assert-Native 'Windows launcher and embedded UI smoke test'
} finally {
  if ($started) {
    & $pgCtl -D $cluster -m fast -w stop
  }
  Pop-Location
  foreach ($name in $previous.Keys) {
    [Environment]::SetEnvironmentVariable($name, $previous[$name], 'Process')
  }
  # Last, once the server is stopped. Best effort, so it cannot hide a failure above.
  Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
  if (Test-Path -LiteralPath $root) { Write-Warning "Temporary folder left behind: $root" }
}
