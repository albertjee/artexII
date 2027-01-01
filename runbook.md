# ARTEX runbook: adding tasks through the HTTP API

This runbook shows how to log in to a locally running FailSafe ARTEX instance and create penetration-testing tasks with `POST /api/tasks`, using three OWASP Juice Shop challenges as examples.

> **Scope note:** `https://juice-shop.github.io/` is the static project/docs site and has no challenge app. The challenges live in the live demo app at `https://juice-shop.herokuapp.com`. Every example prompt below is scoped to that live demo host only. Only test targets you are authorized to test.

## 1. Prerequisites

- ARTEX is running locally. From this checkout on Windows:

  ```powershell
  .\artexII.bat
  ```

  The console listens on `http://127.0.0.1:8787` and the recording proxy on `http://127.0.0.1:8788`.
- The admin password is initialized (`POST /api/auth/init` once, or already set in the local database). The username is always `ARTEX`. To change it or reset a forgotten password, see [§7. Updating or resetting the admin password](#7-updating-or-resetting-the-admin-password).
- An LLM profile is configured in the console (or the default active profile is used when `llm_profile_id` is omitted).
- `curl` and `jq` for the bash examples, or PowerShell 5.1+ for the PowerShell examples.
- If you enabled the optional HTTP Basic Auth gate, satisfy it first (`curl -u <user>:<pass>`); the admin JWT below is a second, separate layer.
- Findings, traffic and task artifacts are written under the configured data directory. Do not commit tokens, passwords or engagement data.

Set the connection variables once per shell:

### bash (Git Bash / WSL)

```bash
export ARTEX_URL="http://127.0.0.1:8787"
read -rsp "ARTEX admin password: " ARTEX_PASSWORD; echo
```

### PowerShell

```powershell
$env:ARTEX_URL = "http://127.0.0.1:8787"
$env:ARTEX_PASSWORD = Read-Host "ARTEX admin password" -AsSecureString |
  ForEach-Object { [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($_)) }
```

## 2. Log in and get a JWT

`POST /api/auth/login` takes `{"username":"ARTEX","password":"..."}` and returns `{"token":"<JWT>"}` (it also sets an `HttpOnly` admin cookie for browser use). The token is sent on later requests as `Authorization: Bearer <JWT>`.

Request:

```http
POST /api/auth/login
Content-Type: application/json

{"username":"ARTEX","password":"<ADMIN_PASSWORD>"}
```

Successful response (`200`):

```json
{"token": "<JWT>"}
```

### bash

```bash
TOKEN=$(curl -sS -X POST "$ARTEX_URL/api/auth/login" \
  -H 'Content-Type: application/json' \
  --data "$(jq -n --arg p "$ARTEX_PASSWORD" '{username:"ARTEX", password:$p}')" |
  jq -r .token)

test -n "$TOKEN" && test "$TOKEN" != "null" && echo "got token"
```

### PowerShell

```powershell
$loginBody = @{ username = "ARTEX"; password = $env:ARTEX_PASSWORD } | ConvertTo-Json
$TOKEN = (Invoke-RestMethod -Method Post -Uri "$env:ARTEX_URL/api/auth/login" `
  -ContentType 'application/json' -Body $loginBody).token
```

On failure:

- `401 {"error":"incorrect username or password", ...}`: wrong password or username is not `ARTEX`.
- `403 password_not_initialized`: set a password first with `POST /api/auth/init` and body `{"password":"<new password>"}`.

## 3. Create a task

Endpoint: `POST /api/tasks` with `Authorization: Bearer <JWT>` and `Content-Type: application/json`. A successful creation returns `201` with the task object (`TaskDTO`). The minimum useful body is `description` + `goal`; the examples below also set tuned options.

### Example 1: DOM XSS

Body (`task-dom-xss.json`):

```json
{
  "name": "Juice Shop - DOM XSS",
  "description": "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Find a DOM-based cross-site scripting vulnerability: identify an input where client-side JavaScript takes user-controlled data and writes it to a dangerous DOM sink, and demonstrate script execution in the browser with a harmless payload.",
  "goal": "Solve the Juice Shop challenge \"DOM XSS\": trigger an alert box on https://juice-shop.herokuapp.com/ via a DOM XSS payload. Record the vulnerable URL, the input, the DOM source and sink, and exact reproduction steps with evidence.",
  "seed_first_intent": true,
  "timeout_seconds": 1800,
  "worker_count": 2,
  "coverage_enabled": true,
  "remark": "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
}
```

bash:

```bash
curl -sS -X POST "$ARTEX_URL/api/tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @task-dom-xss.json
```

PowerShell:

```powershell
$body = @{
  name              = "Juice Shop - DOM XSS"
  description       = "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Find a DOM-based cross-site scripting vulnerability: identify an input where client-side JavaScript takes user-controlled data and writes it to a dangerous DOM sink, and demonstrate script execution in the browser with a harmless payload."
  goal              = "Solve the Juice Shop challenge ""DOM XSS"": trigger an alert box on https://juice-shop.herokuapp.com/ via a DOM XSS payload. Record the vulnerable URL, the input, the DOM source and sink, and exact reproduction steps with evidence."
  seed_first_intent = $true
  timeout_seconds   = 1800
  worker_count      = 2
  coverage_enabled  = $true
  remark             = "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "$env:ARTEX_URL/api/tasks" `
  -Headers @{ Authorization = "Bearer $TOKEN" } `
  -ContentType 'application/json' -Body $body
```

### Example 2: View another user's shopping basket (broken access control)

Body (`task-basket.json`):

```json
{
  "name": "Juice Shop - View another user's basket",
  "description": "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Test whether one authenticated customer can read another customer's shopping basket by tampering with the basket identifier sent by the client (broken object-level authorization).",
  "goal": "Solve the Juice Shop challenge \"View Basket\": using two accounts (register your own test accounts if needed), prove that account A can read account B's shopping basket. Record the exact endpoints, requests, responses and evidence.",
  "seed_first_intent": true,
  "timeout_seconds": 1800,
  "worker_count": 2,
  "coverage_enabled": true,
  "remark": "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
}
```

bash:

```bash
curl -sS -X POST "$ARTEX_URL/api/tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @task-basket.json
```

PowerShell:

```powershell
$body = @{
  name              = "Juice Shop - View another user's basket"
  description       = "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Test whether one authenticated customer can read another customer's shopping basket by tampering with the basket identifier sent by the client (broken object-level authorization)."
  goal              = "Solve the Juice Shop challenge ""View Basket"": using two accounts (register your own test accounts if needed), prove that account A can read account B's shopping basket. Record the exact endpoints, requests, responses and evidence."
  seed_first_intent = $true
  timeout_seconds   = 1800
  worker_count      = 2
  coverage_enabled  = $true
  remark             = "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "$env:ARTEX_URL/api/tasks" `
  -Headers @{ Authorization = "Bearer $TOKEN" } `
  -ContentType 'application/json' -Body $body
```

### Example 3: Log in as the administrator via SQL injection

Body (`task-sqli-admin.json`):

```json
{
  "name": "Juice Shop - Admin login via SQL injection",
  "description": "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Test the login form for SQL injection and attempt to authenticate as the administrator account. Do not perform destructive actions once logged in.",
  "goal": "Solve the Juice Shop challenge \"Login Admin\": log in as the administrator through SQL injection on the login form. Record the exact payload, request, response, and proof of the resulting admin session.",
  "seed_first_intent": true,
  "timeout_seconds": 1800,
  "worker_count": 2,
  "coverage_enabled": true,
  "remark": "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
}
```

bash:

```bash
curl -sS -X POST "$ARTEX_URL/api/tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  --data-binary @task-sqli-admin.json
```

PowerShell:

```powershell
$body = @{
  name              = "Juice Shop - Admin login via SQL injection"
  description       = "Target: https://juice-shop.herokuapp.com (OWASP Juice Shop live demo). Scope is limited to this host only. Test the login form for SQL injection and attempt to authenticate as the administrator account. Do not perform destructive actions once logged in."
  goal              = "Solve the Juice Shop challenge ""Login Admin"": log in as the administrator through SQL injection on the login form. Record the exact payload, request, response, and proof of the resulting admin session."
  seed_first_intent = $true
  timeout_seconds   = 1800
  worker_count      = 2
  coverage_enabled  = $true
  remark             = "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com)."
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Method Post -Uri "$env:ARTEX_URL/api/tasks" `
  -Headers @{ Authorization = "Bearer $TOKEN" } `
  -ContentType 'application/json' -Body $body
```

### Successful response (`201`)

The response is the created task (`TaskDTO`). The fields you need right away are `id`, `exploration_id`, `name`, `status`, `description`, `goal`, `coverage_enabled`, `worker_count` and `created_at`. Example shape (values abbreviated):

```json
{
  "id": "42",
  "exploration_id": 42,
  "name": "Juice Shop - DOM XSS",
  "remark": "Runbook example - OWASP Juice Shop live demo only (https://juice-shop.herokuapp.com).",
  "description": "Target: https://juice-shop.herokuapp.com ...",
  "goal": "Solve the Juice Shop challenge \"DOM XSS\": ...",
  "status": "running",
  "created_at": "2026-12-31T10:00:00Z",
  "coverage_enabled": true,
  "share_global_assets": false,
  "worker_count": 2,
  "worker_actual_count": 2,
  "worker_target_count": 2
}
```

Possible errors:

- `400 bad json: ...` or another `400` validation message (for example an invalid `worker_count` or `no_result_*` option).
- `401 unauthorized` when the bearer token is missing, malformed or expired. Log in again.

### Create all three in sequence

bash:

```bash
for f in task-dom-xss.json task-basket.json task-sqli-admin.json; do
  curl -sS -X POST "$ARTEX_URL/api/tasks" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' \
    --data-binary @$f | jq '{id, name, status}'
done
```

PowerShell: run the three PowerShell blocks above, one after another; each prints the created task object.

## 4. Verify and manage the tasks

### List all tasks

```bash
curl -sS "$ARTEX_URL/api/tasks" -H "Authorization: Bearer $TOKEN" | jq '.tasks[] | {id, name, status}'
```

```powershell
(Invoke-RestMethod -Uri "$env:ARTEX_URL/api/tasks" -Headers @{ Authorization = "Bearer $TOKEN" }).tasks |
  Select-Object id, name, status
```

`GET /api/tasks` returns `{"tasks": [...], "active": "<task id or empty>"}`.

### Get one task

```bash
curl -sS "$ARTEX_URL/api/tasks/42" -H "Authorization: Bearer $TOKEN" | jq
```

```powershell
Invoke-RestMethod -Uri "$env:ARTEX_URL/api/tasks/42" -Headers @{ Authorization = "Bearer $TOKEN" }
```

### Delete a task

`DELETE /api/tasks/{id}` accepts an optional JSON body with `delete_files`, `delete_findings` and `delete_llm_records` booleans:

```bash
curl -sS -X DELETE "$ARTEX_URL/api/tasks/42" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"delete_files":true,"delete_findings":true,"delete_llm_records":true}'
```

## 5. `POST /api/tasks` field reference

Fields used above:

| Field | Type | Meaning |
|---|---|---|
| `name` | string | Optional task name. Omitted/empty = unnamed. |
| `description` | string | What the task is about. Blank defaults to `Untitled task`. |
| `goal` | string | The objective the agents must achieve. |
| `seed_first_intent` | boolean | `true` dispatches one seed intent (content = `description` + `goal`) at creation so a worker starts testing right away instead of waiting for the first planner round. Default `false`. |
| `timeout_seconds` | integer | Task-level time limit in seconds. `0`/omitted = no time limit. |
| `worker_count` | integer | Worker slots for this task. `0`/omitted = global default; maximum `50`. |
| `coverage_enabled` | boolean | Asset-coverage feature. Omitted = `true`; `false` disables coverage computation/display and scope accumulation. |
| `remark` | string | Free-form note, at most 2000 characters. |

Other optional creation fields (from `createTaskReq` in `server/server.go`): `category_id`, `llm_profile_id`, `llm_profile_ids`, `source_task_ids`, `company_ids`, `no_result_seconds`, `no_result_min_findings`, `no_result_min_severity`, `plan_heartbeat_seconds`, `share_global_assets`, `schedule`, `intercept_rules`.

## 6. Quick reference

| Action | Method and path |
|---|---|
| Set password (first time only) | `POST /api/auth/init` (or `/setup` page) |
| Change password (signed in) | `POST /api/auth/change-password` (or UI **Change password**) |
| Reset forgotten password (Windows) | `.\reset-password.ps1` — see §7 |
| Reset forgotten password (Linux/macOS/Docker) | `./reset-password.sh` — see §7 |
| Log in and get JWT | `POST /api/auth/login` |
| Create a task | `POST /api/tasks` |
| List tasks | `GET /api/tasks` |
| Get a task | `GET /api/tasks/{id}` |
| Update task metadata | `PATCH /api/tasks/{id}` |
| Delete a task | `DELETE /api/tasks/{id}` |
| Health check (no auth) | `GET /api/health` |

Base URL for this local checkout: `http://127.0.0.1:8787`.

## 7. Updating or resetting the admin password

The admin username is always `ARTEX`. A password is **8–72 bytes** (at least 8 characters; 72 bytes is bcrypt's limit, and a Unicode character counts by runes for the minimum but by bytes for the maximum).

| Situation | How | Needs the current password? | Signs out other sessions? |
|---|---|---|---|
| You can log in and want to change the password | Console UI **Change password** (or `POST /api/auth/change-password`) | Yes | **Yes** — all other admin tokens become invalid |
| First run, no password exists yet | `/setup` page (or `POST /api/auth/init`) | No | n/a |
| You forgot the password — Windows | `.\reset-password.ps1` in `C:\Dev\ArtexII` | No — needs the local PostgreSQL connection | **Yes** |
| You forgot the password — Linux / macOS / Docker | `./reset-password.sh` | No — needs the local PostgreSQL connection | No (see the note under the steps) |

### 7.1 Change the password from the console (UI)

1. Open `http://127.0.0.1:8787` and sign in as `ARTEX`.
2. Open the account menu — either:
   - the **user button at the bottom of the left sidebar** (avatar/initials + `ARTEX`), or
   - the **account button in the top-right header**, next to the theme switcher.
3. Choose **Change password**.
4. In the **Change password** dialog, fill in:
   - **Current password**
   - **New password**
   - **Confirm new password**
5. Click **Confirm change**. A **"Password changed"** toast appears and the dialog closes. ARTEX rotates the session version and sets a fresh `HttpOnly` admin cookie for this browser; every *other* browser, token or script that was signed in as `ARTEX` is now invalid (it gets `401 token_expired` and must sign in again).
6. Use the new password the next time you log in. No server restart is needed.

### 7.2 Change the password through the API (signed in)

Requires a valid admin JWT (`$TOKEN` from §2):

```bash
curl -sS -X POST "$ARTEX_URL/api/auth/change-password" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"old_password":"<current password>","new_password":"<new password>"}'
```

```powershell
$body = @{ old_password = $env:ARTEX_PASSWORD; new_password = '<new password>' } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$env:ARTEX_URL/api/auth/change-password" `
  -Headers @{ Authorization = "Bearer $TOKEN" } `
  -ContentType 'application/json' -Body $body
```

Success (`200`): `{"ok":true,"token":"<NEW_JWT>"}` and a `Set-Cookie: artex_token=<NEW_JWT>; ...; HttpOnly; SameSite=Strict` header. Store the new token.

Common errors:
- `400 new_password_required` / `400 password_too_short` / `400 password_too_long` — new password missing or outside 8–72 bytes.
- `401 unauthorized` / `401 token_expired` — missing, invalid or outdated JWT (log in again).
- `401 current_password_incorrect` — the current password is wrong.
- `403 password_not_initialized` — no password exists yet; use §7.3.
- `409 current_password_incorrect` (`"password changed; sign in again"`) — the password changed while the request was processed; sign in again.

### 7.3 First-time setup (no password exists yet)

1. Start ARTEX (`.\artexII.bat`) and open `http://127.0.0.1:8787`. When `GET /api/auth/status` returns `{"initialized":false,...}` the console redirects to `/setup`.
2. Enter the new password twice (minimum 8 characters) and submit. You are signed in automatically.
3. API equivalent: `POST /api/auth/init` with `{"password":"<new password>"}` → `200 {"token":"<JWT>"}`. It returns `403 password_already_set` once a password exists (it cannot overwrite an existing password).

### 7.4 Forgot the password — reset on Windows

1. Make sure PostgreSQL is running (the app's `artexII.bat` starts it if needed; check with `C:\Dev\Artex\.pg\pgsql\bin\pg_isready.exe -h 127.0.0.1 -p 5433`).
2. Open **PowerShell** in `C:\Dev\ArtexII`.
3. Run:

   ```powershell
   .\reset-password.ps1
   ```

   If the PowerShell execution policy blocks scripts:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\reset-password.ps1
   ```

   Optionally pass the PostgreSQL client folder: `.\reset-password.ps1 -PgBin 'C:\Dev\Artex\.pg\pgsql\bin'`.
4. At the prompt `Enter new ARTEX admin password (username ARTEX)` type the new password (input is hidden) and press Enter.
5. On success it prints `ARTEX admin password reset. Log in with username ARTEX.`
6. Open `http://127.0.0.1:8787/login`, log in as `ARTEX` with the new password. Existing admin sessions are invalidated. No service restart is needed.

How it works: it reads the PostgreSQL connection from `config.json` in the checkout (or `$env:ARTEX_PG_DSN`; `$env:ARTEX_CONFIG` can point to another config file), finds `psql.exe` via `-PgBin`, `$env:PGBIN`, `C:\Dev\Artex\.pg\pgsql\bin\psql.exe` or `PATH`, computes the bcrypt hash inside PostgreSQL (`pgcrypto`), and in one transaction updates `settings['auth.password_hash']` and rotates `settings['auth.session_version']`. The password is passed over stdin, never on the command line.

Troubleshooting:
- `Configure the PostgreSQL connection before resetting the password` — no `config.json` database section and no `ARTEX_PG_DSN`.
- `psql.exe was not found` — pass `-PgBin 'C:\Dev\Artex\.pg\pgsql\bin'`.
- `Password reset failed; check database role and pgcrypto privileges` — the database user cannot create the `pgcrypto` extension or cannot write `settings`; run it as the table owner/superuser or create the extension once (`CREATE EXTENSION IF NOT EXISTS pgcrypto;`).
- `A Unicode password requires a UTF-8 database` — the database encoding must be `UTF8` for non-ASCII passwords.

### 7.5 Forgot the password — reset on Linux / macOS / Docker

```bash
./reset-password.sh                # local mode; reads --dsn, $ARTEX_PG_DSN, then config.json
./reset-password.sh -m docker      # runs psql inside the compose postgres container (docker-compose.yml or docker-compose.safe.yml)
./reset-password.sh -m docker -c <container>   # name the container explicitly
./reset-password.sh -p 'NewPass!' -y           # non-interactive (visible in shell history — avoid on shared hosts)
```

- Connection options: `--dsn`, `-H/--host`, `-P/--port`, `-U/--user`, `-W/--db-password`, `-d/--dbname`, `--sslmode`, `--config`, `-c/--container`, `--exec compose|docker`.
- It prompts for the new password (hidden) unless `-p` is given, and requires `psql` (local mode) or `docker` (docker mode) and the `pgcrypto` extension.
- **Note:** unlike the UI change and `reset-password.ps1`, `reset-password.sh` updates only `auth.password_hash`; it does **not** rotate `auth.session_version`, so admin tokens issued before the reset stay valid until they expire (JWT lifetime is 7 days). To revoke them too, run against the same database:

  ```sql
  INSERT INTO settings(key, value) VALUES ('auth.session_version', gen_random_uuid()::text)
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now();
  ```

### 7.6 Where the credentials are stored

- `settings` table, key `auth.password_hash` — bcrypt hash (cost 10).
- `settings` table, key `auth.session_version` — random version string embedded in every admin JWT; it is compared on each request, so rotating it immediately invalidates all previously issued tokens. Both the UI change (`RotateAdminPassword`, `db/admin_sessions.go`) and `reset-password.ps1` update both keys in one transaction.
- The optional **HTTP Basic Auth gate** (Settings → Basic Auth) has its own separate username/password and is unrelated to the ARTEX admin password. There is no "Forgot password" link on the login page: if you cannot sign in, use §7.4 or §7.5 on the machine that hosts the database.
