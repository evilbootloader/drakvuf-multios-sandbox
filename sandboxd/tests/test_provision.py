"""platform/garage/provision.sh, when the store or a file does not answer: it ends, and api.env stays as it was.

Until 2027-01-01 a list of keys that failed was an empty one, and a second key of the same name was made. A secret that could not be
read was written as an empty one, and an api.env that could not be read lost the JWT signing key and every other line.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = (ROOT / "platform/garage/provision.sh").read_text()
#: What the API has beside the store's two lines
ENV = "JWT_SIGNING_KEY=the-first\nS3_ACCESS_KEY=old\nS3_SECRET_KEY=old\nRETENTION_DAYS=30\n"
#: A store that keeps its keys as `garage` lists them. The command $LOST, a pattern, gets no answer, or the part $PART of one
GARAGE = """#!/bin/bash
S={state}; shift 2; echo "$*" >> $S/asked
case "$*" in $LOST) printf "$PART"; echo "Error: unable to connect" >&2; exit 1;; esac
case "$*" in
  "key list") echo "ID  Created  Name  Expiration"; cat $S/keys;;
  "key create "*) echo "GK$RANDOM$RANDOM  2027-01-01  $3  never" >> $S/keys;;
  "key delete "*) grep -v "^$3 " $S/keys > $S/keys.new; mv $S/keys.new $S/keys;;
  "key info "*) [ "$(grep -c " $3 " $S/keys)" = 1 ] || exit 1; echo "Key ID: $(grep " $3 " $S/keys | cut -d' ' -f1)"
                [ -z "$4" ] || echo "Secret key: new";;
esac
"""

pytestmark = pytest.mark.skipif(not shutil.which("bash") or not shutil.which("sh"), reason="no shell")


class Store:
    def __init__(self, tmp: Path, env: str | None = ENV, keys: str = "GK1  2026-12-01  objects-api  never\n"):
        self.tmp, self.api_env, self.keys = tmp, tmp / "etc/api.env", tmp / "keys"
        self.api_env.parent.mkdir()
        if env is not None:
            self.api_env.write_text(env)
            self.api_env.chmod(0o600)
        self.keys.write_text(keys)
        (tmp / "garage.toml").write_text('s3_region = "eu-central-1"\n')
        self.script = self._program("provision.sh", SCRIPT.replace("api_env=/etc/sandbox_platform/api.env", f"api_env={self.api_env}"))
        self._program("bin/garage", GARAGE.format(state=tmp))
        # Is boto3 there, and the two S3 calls
        self._program("bin/python", "#!/bin/bash\n[ \"$1\" != - ] || cat > /dev/null\n")
        self._program("bin/grep", f'#!/bin/bash\n[ "${{@: -1}}" != "$UNREADABLE" ] || {{ echo "grep: read error" >&2; exit 2; }}\nexec {shutil.which("grep")} "$@"\n')

    def _program(self, name: str, text: str) -> Path:
        path = self.tmp / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)
        return path

    def provision(self, **env):
        if not os.access(self.script, os.X_OK):
            pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")
        return subprocess.run(["sh", str(self.script)], capture_output=True, text=True, timeout=60, env={
            "PATH": f"{self.tmp}/bin:{os.environ['PATH']}", "GARAGE_CONFIG": str(self.tmp / "garage.toml"), "PYTHON": str(self.tmp / "bin/python"),
            "BROWSER_ORIGIN": "https://sandbox.test", "BUCKET_QUOTA": "1GiB", "LOST": "-", **env})

    def names(self) -> list[str]:
        return [line.split()[2] for line in self.keys.read_text().splitlines()]


def test_the_path_that_is_replaced_here_is_the_scripts():
    assert SCRIPT.count("api_env=/etc/sandbox_platform/api.env") == 1


@pytest.mark.parametrize("env", [ENV, "S3_ACCESS_KEY=old\nS3_SECRET_KEY=old\n", None], ids=["in use", "no other line", "none"])
def test_the_store_s_key_goes_into_api_env_and_the_rest_stays(tmp_path, env):
    store = Store(tmp_path, env)
    done = store.provision()
    assert done.returncode == 0, done.stderr
    lines = store.api_env.read_text().splitlines()
    assert lines[-2:] == ["S3_ACCESS_KEY=GK1", "S3_SECRET_KEY=new"]
    assert lines[:-2] == [line for line in (env or "").splitlines() if not line.startswith("S3_")]
    assert store.api_env.stat().st_mode & 0o777 == 0o600
    assert store.names() == ["objects-api"] and [file.name for file in store.api_env.parent.iterdir()] == ["api.env"]


def test_a_new_store_gets_one_key_and_what_an_aborted_run_left_goes(tmp_path):
    store = Store(tmp_path, None, keys="GK7  2026-12-01  objects-provision-ephemeral  never\n")
    done = store.provision()
    assert done.returncode == 0, done.stderr
    assert store.names() == ["objects-api"]


@pytest.mark.parametrize("lost, said", [("key list", "does not list its keys"),
                                        ("key info objects-api --show-secret", "could not read the secret"),
                                        ("key info objects-api", "could not read the id")])
@pytest.mark.parametrize("keys", ["", "GK1  2026-12-01  objects-api  never\n"], ids=["new", "in use"])
@pytest.mark.parametrize("part", ["", "ID  Created  Name  Expiration\\nKey ID: GK\\nSecret key: 0123ab"], ids=["nothing", "a part"])
def test_a_store_that_does_not_answer_changes_nothing(tmp_path, lost, said, keys, part):
    """A part of an answer looks like one: six characters of a secret were written over the whole one."""
    store = Store(tmp_path, keys=keys)
    done = store.provision(LOST=lost, PART=part)
    assert "0123ab" not in done.stdout + done.stderr
    assert done.returncode != 0 and said in done.stderr
    assert "several keys" not in done.stderr
    assert store.api_env.read_text() == ENV
    assert store.names().count("objects-api") == (0 if lost == "key list" and not keys else 1)
    assert store.provision().returncode == 0 and store.names() == ["objects-api"], "the next run puts it right"


def test_an_api_env_that_cannot_be_read_keeps_its_lines(tmp_path):
    store = Store(tmp_path)
    done = store.provision(UNREADABLE=str(store.api_env))
    assert done.returncode != 0 and re.search(r"api\.env could not be read\. It was not changed", done.stderr)
    assert store.api_env.read_text() == ENV and [file.name for file in store.api_env.parent.iterdir()] == ["api.env"]
