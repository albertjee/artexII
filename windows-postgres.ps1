function Get-ArtexPostgresUri {
  param([string]$ConfigPath)

  $raw = $env:ARTEX_PG_DSN
  if (-not $raw) {
    if ($env:ARTEX_CONFIG) { $ConfigPath = $env:ARTEX_CONFIG }
    if (-not (Test-Path -LiteralPath $ConfigPath)) { return }
    $database = (Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json).database
    if (-not $database) { return }
    $raw = $database.dsn
    if (-not $raw) {
      if (-not ($database.host -or $database.user -or $database.dbname)) { return }
      $hostname = if ($database.host) { $database.host } else { '127.0.0.1' }
      if ($hostname -match ':' -and $hostname -notmatch '^\[') { $hostname = "[$hostname]" }
      $port = if ($database.port) { $database.port } else { 5432 }
      $sslmode = if ($database.sslmode) { $database.sslmode } else { 'disable' }
      $credentials = if ($database.user) {
        $user = [Uri]::EscapeDataString($database.user)
        if ($database.password) { $user += ':' + [Uri]::EscapeDataString($database.password) }
        $user + '@'
      } else { '' }
      $name = [Uri]::EscapeDataString([string]$database.dbname)
      $raw = "postgres://$($credentials)$($hostname):$port/$($name)?sslmode=$([Uri]::EscapeDataString($sslmode))"
    }
  }
  $raw = $raw.Trim()
  if ($raw -notmatch '^postgres(?:ql)?://') {
    # Convert libpq's key=value form to URI query options.
    $pattern = @'
\G\s*(?<key>[a-z_][a-z0-9_]*)\s*=\s*(?:'(?<value>(?:\\.|[^'\\])*)'|(?<value>(?:\\.|[^\\\s'])*))
'@
    $options = @()
    $end = 0
    foreach ($match in [regex]::Matches($raw, $pattern)) {
      $end = $match.Index + $match.Length
      $key = $match.Groups['key'].Value
      $value = $match.Groups['value'].Value -replace '\\(.)', '$1'
      $options += $key + '=' + [Uri]::EscapeDataString($value)
    }
    if ($end -ne $raw.Length) { throw 'Invalid PostgreSQL connection string' }
    $raw = 'postgresql:///?' + ($options -join '&')
  }
  $uri = $null
  if (-not [Uri]::TryCreate($raw, [UriKind]::Absolute, [ref]$uri) -or
      $uri.Scheme -notin 'postgres','postgresql') {
    throw 'Invalid PostgreSQL connection URI'
  }
  return $uri
}

function Get-ArtexPostgresEndpoint {
  param([string]$ConfigPath)

  try {
    $uri = Get-ArtexPostgresUri $ConfigPath
  } catch {
    # The application resolves connection forms requiring libpq routing, such as multiple hosts.
    return 'defer|defer'
  }
  if ($env:PGSERVICE) { return 'defer|defer' }
  if (-not $uri) {
    $hostname = if ($env:PGHOST) { $env:PGHOST } else { '127.0.0.1' }
    $port = if ($env:PGPORT) { $env:PGPORT } else { 5433 }
  } else {
    $options = @{}
    foreach ($item in $uri.Query.TrimStart('?') -split '&') {
      if (-not $item) { continue }
      $key, $value = $item -split '=', 2
      $options[[Uri]::UnescapeDataString($key)] = [Uri]::UnescapeDataString([string]$value)
    }
    if ($options.service) { return 'defer|defer' }
    $hostname = if ($options.hostaddr) { $options.hostaddr } elseif ($options.host) { $options.host } elseif ($uri.DnsSafeHost) { $uri.DnsSafeHost } elseif ($env:PGHOST) { $env:PGHOST } else { '127.0.0.1' }
    $port = if ($options.port) { $options.port } elseif ($uri.Port -gt 0) { $uri.Port } elseif ($env:PGPORT) { $env:PGPORT } else { 5432 }
  }
  if ($hostname -notmatch '^[a-zA-Z0-9_.:%-]+$' -or $port -notmatch '^\d{1,5}$') { return 'defer|defer' }
  return "$hostname|$port"
}

# pg_ctl runs in its own hidden console, so console events sent to the launcher do
# not reach the server. cmd writes pg_ctl's output to a file: redirecting it from
# here would hand the server the launcher's handles, and a caller would wait on them.
# Reads PGCTL_EXE, PGDATA, PGLOG, READYHOST and READYPORT.
function Start-ArtexPostgres {
  $temp = [IO.Path]::GetTempPath()
  # The server keeps its start's output file open, so older files are removed here.
  Remove-Item -Path (Join-Path $temp 'artex-pgstart-*.out') -ErrorAction SilentlyContinue
  $env:PGSTARTOUT = Join-Path $temp "artex-pgstart-$([guid]::NewGuid().ToString('N')).out"
  $env:PGDATA = $env:PGDATA.TrimEnd('\')
  # cmd expands these itself, so the paths are not quoted a second time.
  $arguments = '/d /v:off /s /c ""%PGCTL_EXE%" -D "%PGDATA%" -l "%PGLOG%" -o "-h %READYHOST% -p %READYPORT%" start >"%PGSTARTOUT%" 2>&1"'
  $process = Start-Process -FilePath $env:ComSpec -ArgumentList $arguments -WindowStyle Hidden -PassThru
  $null = $process.Handle # keeps ExitCode readable in Windows PowerShell
  $process.WaitForExit()
  if ($process.ExitCode -ne 0 -and (Test-Path -LiteralPath $env:PGSTARTOUT)) {
    [Console]::Error.Write((Get-Content -LiteralPath $env:PGSTARTOUT -Raw))
  }
  Remove-Item -LiteralPath $env:PGSTARTOUT -ErrorAction SilentlyContinue
  exit $process.ExitCode
}
