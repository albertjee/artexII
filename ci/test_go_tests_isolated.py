"""Runner behaviour, with go and psql replaced so no database is needed."""

import contextlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RUNNER = Path(__file__).with_name("go-tests-isolated.py")


def run_runner(drop_fails, extra_args=()):
    """Run one fake passing test; return the exit code and the SQL sent to psql."""
    statements = []

    def run(command, **_):
        if "--dbname" in command:
            statements.append(command[-1])
            if drop_fails and command[-1].startswith("DROP"):
                raise subprocess.CalledProcessError(1, command, stderr="refused")
        return subprocess.CompletedProcess(command, 0, "--- PASS: TestOne\n", "")

    def check_output(command, **_):
        if command[:2] == ["go", "list"]:
            return "example/pkg|.|1|0\n"
        return "TestOne\n"

    with tempfile.TemporaryDirectory() as output, mock.patch.object(
        sys, "argv", [str(RUNNER), "--output", output, *extra_args]
    ), mock.patch.dict(
        os.environ, {"ARTEX_TEST_ADMIN_DSN": "postgres://u@127.0.0.1:1/postgres"}
    ), mock.patch("subprocess.run", run), mock.patch(
        "subprocess.check_output", check_output
    ), mock.patch("time.sleep"), contextlib.redirect_stdout(io.StringIO()):
        try:
            runpy.run_path(str(RUNNER), run_name="__main__")
        except SystemExit as stop:
            return stop.code, statements
    return 0, statements


class RunnerTest(unittest.TestCase):
    def test_exits_zero_when_tests_pass_and_databases_drop(self):
        self.assertEqual(run_runner(drop_fails=False)[0], 0)

    def test_exits_nonzero_when_a_database_is_not_dropped(self):
        self.assertEqual(run_runner(drop_fails=True)[0], 1)

    def test_names_databases_with_the_requested_prefix(self):
        _, statements = run_runner(False, ["--database-prefix", "scratch_"])
        self.assertRegex(statements[0], r'^CREATE DATABASE "scratch_[0-9a-f]{16}"$')


if __name__ == "__main__":
    unittest.main()
