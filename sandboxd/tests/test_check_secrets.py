"""scripts/check-secrets.sh, which the owner's push hook and CI run: it finds a
secret of this project's own formats, says where, and does not repeat it --
CI keeps the log, after the file is corrected and the history rewritten.

Run on a repository made for the test, with no trufflehog in reach. The
secrets are made up, and put together here so that this file has none.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-secrets.sh"
VALUE = "Zq7" + "x9Kd" * 8
HEX = "0a1b2c3d" * 8


@pytest.fixture
def scan(tmp_path):
    """Scan a repository of these files, by the interpreter the hook has or by bash: (exit status, all it printed)."""
    if not shutil.which("git"):
        pytest.skip("no git: the secret scan was not run")
    repository = tmp_path / "repository"
    (repository / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, repository / "scripts" / SCRIPT.name)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path), "LC_ALL": "C.UTF-8"}
    subprocess.run(["git", "init", "-q", str(repository)], check=True, env=env)

    def run(files: dict, shell: str = "sh"):
        for name, text in files.items():
            (repository / name).write_text(text)
        done = subprocess.run([shell, str(repository / "scripts" / SCRIPT.name), "--tree"], env=env,
                              capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr
    return run


@pytest.mark.parametrize("shell", ["sh", "bash"])
@pytest.mark.parametrize("label, line, secret", [
    ("WORKER_TOKEN value", "WORKER_" + "TOKEN=" + VALUE, VALUE),
    ("MinIO / S3 secret", "S3_SECRET_" + f'KEY="{VALUE}"', VALUE),
    ("Garage rpc_secret / admin_token", "rpc_" + f'secret = "{HEX}"', HEX),
    ("Garage access key id", "id: " + "GK" + HEX[:24], "GK" + HEX[:24]),
    ("Cloudflare Access AUD", "ACCESS_" + "AUD=" + HEX, HEX),
    ("crypt(3) password hash", "hash: $" + "6$" + VALUE, VALUE),
    ("private key block", "-----BEGIN RSA " + "PRIVATE KEY-----" + VALUE, VALUE),
])
def test_a_planted_secret_stops_the_push_and_is_not_repeated(scan, shell, label, line, secret):
    status, said = scan({"notes.md": f"first\n{line}\n", "a name with: signs.txt": f"{line}\n"}, shell)
    assert status == 1 and "REFUSING" in said and f"SECRET PATTERN: {label}" in said
    assert secret not in said and secret[:12] not in said
    assert "    notes.md:2\n" in said and "a name with" in said


def test_a_redacted_example_is_no_secret(scan):
    status, said = scan({"notes.md": "WORKER_" + "TOKEN=REDACTED-0123456789abcdef\n"})
    assert status == 0 and "no secrets found" in said


def test_a_file_git_would_not_take_is_not_read(scan):
    status, said = scan({".gitignore": "site.conf\n", "site.conf": "WORKER_" + "TOKEN=" + VALUE + "\n"})
    assert status == 0 and VALUE not in said


def test_what_trufflehog_finds_is_not_repeated_either(scan, tmp_path):
    stub = tmp_path / ".local" / "bin" / "trufflehog"
    stub.parent.mkdir(parents=True)
    stub.write_text('#!/bin/sh\necho \'{"SourceMetadata":{"Data":{"Filesystem":{"file":"notes.md","line":2}}},'
                    '"DetectorName":"Made","Raw":"' + VALUE + '"}\'\nexit 183\n')
    stub.chmod(0o755)
    if not os.access(stub, os.X_OK):
        pytest.skip("the temporary directory is noexec")
    status, said = scan({"notes.md": "nothing\n"})
    assert status == 1 and "Made  notes.md:2" in said and VALUE not in said


@pytest.mark.parametrize("ignored", [True, False])
def test_an_audits_files_are_left_out_only_where_git_ignores_them(scan, tmp_path, ignored):
    """Its downloaded dependencies stopped a push with 66 made-up keys. A clone that does not ignore the directory would commit it."""
    stub = tmp_path / ".local" / "bin" / "trufflehog"
    stub.parent.mkdir(parents=True)
    stub.write_text('#!/bin/sh\nfor a in "$@"; do case "$a" in --exclude-paths=*) cat "${a#*=}" > "$HOME/left-out" ;; esac; done\n')
    stub.chmod(0o755)
    if not os.access(stub, os.X_OK):
        pytest.skip("the temporary directory is noexec")
    status, _ = scan({".gitignore": "/audits/\n" if ignored else "/other/\n"})
    left_out = (tmp_path / "left-out").read_text().splitlines()
    assert status == 0 and ("^audits/" in left_out) is ignored and "^profiles/" in left_out
