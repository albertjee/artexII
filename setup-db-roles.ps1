# Separates the PostgreSQL role ARTEX runs as from the role tests run as.
# Safe to run again. Needs psql and a superuser; psql asks for the superuser's
# password itself unless PGPASSWORD or pgpass.conf supplies it.
#
# The server, app role, app database and app password come from ARTEX_PG_DSN or
# config.json. The test role's password comes from ARTEX_TEST_ROLE_PASSWORD or a
# prompt. No password is taken from the command line or printed.
param(
  [string]$SuperUser = 'postgres',
  [string]$TestRole = 'artex_test',
  [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json'),
  [string]$PgBin = $env:PGBIN
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-postgres.ps1')

$uri = Get-ArtexPostgresUri $ConfigPath
if (-not $uri) { throw 'No database is configured: set ARTEX_PG_DSN or add a database section to config.json' }
$options = @{}
foreach ($item in $uri.Query.TrimStart('?') -split '&') {
  if (-not $item) { continue }
  $key, $value = $item -split '=', 2
  $options[$key] = [Uri]::UnescapeDataString([string]$value)
}
$user, $password = $uri.UserInfo -split ':', 2
$appRole = if ($options.user) { $options.user } else { [Uri]::UnescapeDataString([string]$user) }
$appPassword = if ($options.password) { $options.password } else { [Uri]::UnescapeDataString([string]$password) }
$database = if ($options.dbname) { $options.dbname } else { [Uri]::UnescapeDataString($uri.AbsolutePath.TrimStart('/')) }
$hostname = if ($options.host) { $options.host } elseif ($uri.DnsSafeHost) { $uri.DnsSafeHost } else { '127.0.0.1' }
$port = if ($options.port) { $options.port } elseif ($uri.Port -gt 0) { $uri.Port } else { 5432 }
if (-not $appRole -or -not $database) { throw 'The database configuration must name a user and a database' }
if ($database -in 'postgres', 'template0', 'template1') { throw "ARTEX needs its own database, not $database" }

$testPassword = $env:ARTEX_TEST_ROLE_PASSWORD
if (-not $testPassword) {
  $secure = Read-Host "Password for the test role $TestRole (empty keeps the existing one)" -AsSecureString
  $testPassword = [Net.NetworkCredential]::new('', $secure).Password
}
# psql reads these in the console code page, ARTEX sends UTF-8: only ASCII agrees.
foreach ($value in $appPassword, $testPassword) {
  if ($value -and $value -cmatch '[^\x20-\x7e]') { throw 'Use printable ASCII characters in database passwords' }
}

$psql = if ($PgBin) { Join-Path $PgBin 'psql.exe' } else { 'psql' }

# Values reach psql through the environment and \getenv, never through arguments.
$sql = @'
\set VERBOSITY terse
\getenv app_role ARTEX_SETUP_APP_ROLE
\getenv app_password ARTEX_SETUP_APP_PASSWORD
\getenv app_db ARTEX_SETUP_DATABASE
\getenv test_role ARTEX_SETUP_TEST_ROLE
\getenv test_password ARTEX_SETUP_TEST_PASSWORD
SET client_min_messages = warning;
-- Keep the password statements out of the server log.
SET log_statement = 'none';
SET log_min_error_statement = 'panic';
SET log_min_duration_statement = -1;
SET log_min_duration_sample = -1;
SET log_transaction_sample_rate = 0;

SELECT NOT rolsuper AS refused FROM pg_roles WHERE rolname = current_user \gset
\if :refused
DO $$ BEGIN RAISE EXCEPTION 'connect as a PostgreSQL superuser (-SuperUser)'; END $$;
\endif
SELECT :'app_role' = :'test_role'
    OR current_user IN (:'app_role', :'test_role')
    OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN (:'app_role', :'test_role') AND rolsuper) AS refused \gset
\if :refused
DO $$ BEGIN RAISE EXCEPTION 'the app role and the test role must be two different roles, neither of them a superuser'; END $$;
\endif
-- Membership would hand one role the other's rights through SET ROLE.
SELECT EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = :'test_role') AS refused \gset
\if :refused
DO $$ BEGIN RAISE EXCEPTION 'the test role is a member of another role; revoke that or choose another -TestRole'; END $$;
\endif
SELECT EXISTS (SELECT 1 FROM pg_roles app, pg_roles other
    WHERE app.rolname = :'app_role' AND other.oid <> app.oid
      AND (other.rolsuper OR other.rolcreatedb) AND pg_has_role(app.oid, other.oid, 'MEMBER')) AS refused \gset
\if :refused
DO $$ BEGIN RAISE EXCEPTION 'the app role is a member of a role that can create databases; revoke that first'; END $$;
\endif

SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_role') AS create_app \gset
\if :create_app
\if :{?app_password}
\else
DO $$ BEGIN RAISE EXCEPTION 'the app role does not exist: put its password in the database configuration'; END $$;
\endif
CREATE ROLE :"app_role" LOGIN PASSWORD :'app_password';
\endif
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'test_role') AS create_test \gset
\if :create_test
\if :{?test_password}
\else
DO $$ BEGIN RAISE EXCEPTION 'the test role does not exist: give it a password'; END $$;
\endif
CREATE ROLE :"test_role";
\endif

ALTER ROLE :"app_role" NOCREATEDB NOCREATEROLE;
ALTER ROLE :"test_role" LOGIN CREATEDB NOSUPERUSER NOCREATEROLE NOREPLICATION NOBYPASSRLS;
\if :{?test_password}
ALTER ROLE :"test_role" PASSWORD :'test_password';
\endif

SELECT format('CREATE DATABASE %I OWNER %I', :'app_db', :'app_role')
    WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_db') \gexec
ALTER DATABASE :"app_db" OWNER TO :"app_role";
REVOKE ALL ON DATABASE :"app_db" FROM PUBLIC, :"test_role";
GRANT CONNECT, TEMPORARY ON DATABASE :"app_db" TO :"app_role";

SELECT has_database_privilege(:'test_role', :'app_db', 'CONNECT') AS refused \gset
\if :refused
DO $$ BEGIN RAISE EXCEPTION 'the test role can still connect to the app database'; END $$;
\endif
'@

$values = @{
  ARTEX_SETUP_APP_ROLE = $appRole; ARTEX_SETUP_APP_PASSWORD = $appPassword; ARTEX_SETUP_DATABASE = $database
  ARTEX_SETUP_TEST_ROLE = $TestRole; ARTEX_SETUP_TEST_PASSWORD = $testPassword
}
try {
  foreach ($name in $values.Keys) {
    # Only non-empty values: PowerShell 7.5 and later keeps a variable set to '',
    # which psql would take as an empty password.
    if ($values[$name]) { Set-Item "Env:$name" $values[$name] }
    else { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
  }
  $OutputEncoding = [Text.Encoding]::ASCII
  # psql's own errors go to stderr; its exit code decides.
  $ErrorActionPreference = 'Continue'
  $sql | & $psql -X -q -h $hostname -p $port -U $SuperUser -d postgres -v ON_ERROR_STOP=1 -f -
  $code = $LASTEXITCODE
} finally {
  foreach ($name in $values.Keys) { Remove-Item "Env:$name" -ErrorAction SilentlyContinue }
}
if ($code -ne 0) { throw "psql failed with exit code $code; see its message above" }
Write-Host "Done. $appRole owns $database and cannot create databases; $TestRole runs tests and cannot connect to $database."
