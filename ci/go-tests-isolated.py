"""Run every Go test with a fresh PostgreSQL database and process.

Several packages persist task/provider fixtures and start background managers.
Separate processes and databases prevent those fixtures from affecting another
test. Test discovery is automatic: no failing test is filtered out.
"""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import urllib.parse
import uuid

parser = argparse.ArgumentParser()
parser.add_argument("--output", default="artifacts/go-tests")
parser.add_argument("--package", action="append", dest="packages")
parser.add_argument("--test", help="regular expression matching selected top-level test names")
parser.add_argument("--database-prefix", default="artex_test_", help="prefix of the temporary databases")
args = parser.parse_args()
selected = re.compile(args.test) if args.test else None
admin = os.environ["ARTEX_TEST_ADMIN_DSN"]
output = Path(args.output).resolve()
output.mkdir(parents=True, exist_ok=True)
root = Path(__file__).resolve().parents[1]


pgbin = os.environ.get("PGBIN", "")
psql = (
    os.path.join(pgbin, "psql.exe" if os.name == "nt" else "psql") if pgbin else "psql"
)


def split_password(dsn):
    """Return the DSN without its password, and the decoded password."""
    url = urllib.parse.urlsplit(dsn)
    if url.scheme not in ("postgres", "postgresql"):
        raise SystemExit("ARTEX_TEST_ADMIN_DSN must be a postgres:// URL")
    userinfo, at, host = url.netloc.rpartition("@")
    user, _, password = userinfo.partition(":")
    password = urllib.parse.unquote(password)
    # Filter the raw query: re-encoding it would turn %20 into "+", which libpq
    # does not read as a space.
    kept = []
    for item in url.query.split("&"):
        key, _, value = item.partition("=")
        if key == "password":
            password = urllib.parse.unquote(value)
        else:
            kept.append(item)
    url = url._replace(netloc=user + at + host, query="&".join(kept))
    return urllib.parse.urlunsplit(url), password


# The password goes to psql by environment so it never appears in argv or errors.
public_admin, password = split_password(admin)
psql_env = dict(os.environ, PGPASSWORD=password) if password else None


def redact(text):
    for secret in (password, urllib.parse.quote(password, safe="")):
        if secret:
            text = text.replace(secret, "********")
    return text


def database_sql(statement):
    subprocess.run(
        [
            psql,
            "--dbname",
            public_admin,
            "-X",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            statement,
        ],
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=psql_env,
    )


def drop_database(name):
    """Drop a test database; return False when the server keeps refusing."""
    force = f'DROP DATABASE "{name}" WITH (FORCE)'
    plain = f'DROP DATABASE "{name}"'
    # A non-superuser may not terminate every backend (autovacuum, for one), so
    # retry, then wait for the sessions to leave and drop without FORCE.
    for statement, wait in (
        (force, 0),
        (force, 1),
        (plain, 2),
        (plain, 5),
        (plain, 10),
    ):
        time.sleep(wait)
        try:
            database_sql(statement)
            return True
        except subprocess.CalledProcessError as error:
            reason = error.stderr.strip()
    print(f"NOT DROPPED {name}: {reason}", flush=True)
    return False


def test_dsn(name):
    return urllib.parse.urlunsplit(
        urllib.parse.urlsplit(admin)._replace(path="/" + name)
    )


packages = subprocess.check_output(
    [
        "go",
        "list",
        "-f",
        "{{.ImportPath}}|{{.Dir}}|{{len .TestGoFiles}}|{{len .XTestGoFiles}}",
        *(args.packages or ["./..."]),
    ],
    cwd=root,
    encoding="utf-8",
).splitlines()
summary = {"passed": [], "failed": [], "skipped_subtests": [], "not_dropped": []}
with tempfile.TemporaryDirectory(prefix="artex-test-binaries-") as temporary:
    for index, package in enumerate(packages):
        import_path, directory, internal, external = package.split("|")
        if int(internal) + int(external) == 0:
            continue
        # Windows can only re-run a .exe from a .cmd shim, as some fixtures do.
        suffix = ".test.exe" if os.name == "nt" else ".test"
        binary = Path(temporary) / f"package-{index}{suffix}"
        subprocess.run(
            ["go", "test", "-c", "-o", str(binary), import_path], cwd=root, check=True
        )
        discovery_env = dict(os.environ)
        discovery_env.pop("ARTEX_PG_DSN", None)
        listing = subprocess.check_output(
            [str(binary), "-test.list", "^Test"],
            cwd=directory,
            env=discovery_env,
            encoding="utf-8",
            errors="replace",
        )
        tests = [
            name for name in listing.splitlines()
            if re.fullmatch(r"Test\w+", name) and (selected is None or selected.search(name))
        ]
        for name in tests:
            # Short enough that a test can append its own suffix within 63 bytes.
            database = args.database_prefix + uuid.uuid4().hex[:16]
            database_sql(f'CREATE DATABASE "{database}"')
            env = dict(
                os.environ,
                ARTEX_PG_DSN=test_dsn(database),
                NORMA_RIPGREP_NO_INSTALL="1",
            )
            key = import_path.rsplit("/", 1)[-1] + "-" + name
            label = import_path + "/" + name
            try:
                result = subprocess.run(
                    [
                        str(binary),
                        "-test.v",
                        "-test.timeout=90s",
                        "-test.run",
                        "^" + re.escape(name) + "$",
                    ],
                    cwd=directory,
                    env=env,
                    capture_output=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=100,
                )
                raw = result.stdout + result.stderr
                log = redact(raw)
                (output / (key + ".log")).write_text(log, encoding="utf-8")
                db_skipped = any(
                    reason in raw.lower()
                    for reason in (
                        "postgres unavailable",
                        "no database config",
                        "requires isolated artex_pg_dsn",
                    )
                )
                if result.returncode or db_skipped:
                    summary["failed"].append(label)
                    print("FAIL", label, flush=True)
                    print(log[-12000:], flush=True)
                else:
                    summary["passed"].append(label)
                    summary["skipped_subtests"].extend(
                        line for line in log.splitlines() if "--- SKIP:" in line
                    )
                    print("PASS", label, flush=True)
            except subprocess.TimeoutExpired:
                summary["failed"].append(label)
                print("FAIL (timeout)", label, flush=True)
            finally:
                if not drop_database(database):
                    summary["not_dropped"].append(database)
(output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
print(
    f"{len(summary['passed'])} passed; {len(summary['failed'])} failed; "
    f"{len(summary['skipped_subtests'])} reported skips; "
    f"{len(summary['not_dropped'])} databases not dropped",
    flush=True,
)
if selected is not None and not summary["passed"] and not summary["failed"]:
    raise SystemExit("Selected test pattern matched no tests")
raise SystemExit(1 if summary["failed"] or summary["not_dropped"] else 0)
