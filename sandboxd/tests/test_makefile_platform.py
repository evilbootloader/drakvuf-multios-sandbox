"""`make web_sandbox` on a platform that is already running: the new code has to run afterwards.

2026-12-25: the fixes of 2026-12-24 were on the platform VM's disk since 18:10, and the process that served was the one
started the day before. `systemctl enable --now` leaves a running unit alone. The recipe's own lines run here, with a
systemctl that does what the real one does with a running unit.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="no bash")

SYSTEMCTL = """#!/bin/sh
PATH=/usr/bin:/bin
cd "$(dirname "$0")/.."
now= ; for word in "$@"; do [ "$word" = --now ] && now=1; done
start() { cp unit running; }
case "$1" in
    daemon-reload) cp file unit;;
    enable) [ -n "$now" ] && [ ! -e running ] && start; exit 0;;
    start) [ -e running ] || start;;
    restart) start;;
esac
"""


def recipe() -> str:
    """From the unit's reload to its status line, as make hands it to the shell."""
    lines = (ROOT / "Makefile").read_text().split("\n")
    stop = next(i for i, line in enumerate(lines) if line.startswith("\tsystemctl status sandbox-api"))
    start = max(i for i, line in enumerate(lines[:stop]) if line.startswith("\tsystemctl daemon-reload"))
    return "set -e; \\\n" + "\n".join(line.removeprefix("\t").replace("$$", "$") for line in lines[start:stop]) + "\ntrue\n"


@pytest.mark.parametrize("before", ["old", None])
def test_the_api_runs_the_deployed_code_afterwards(tmp_path, before):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "systemctl").write_text(SYSTEMCTL)
    (tmp_path / "bin" / "systemctl").chmod(0o755)
    if not os.access(tmp_path / "bin" / "systemctl", os.X_OK):
        pytest.skip("no file in the temporary directory can be run here (noexec): set TMPDIR")
    (tmp_path / "file").write_text("new")
    (tmp_path / "unit").write_text("old")
    if before:
        (tmp_path / "running").write_text(before)
    # Nothing else on PATH: where files in tmp_path cannot be run (noexec), the shell would go on to the real systemctl
    subprocess.run([shutil.which("bash"), "-c", recipe()], check=True, timeout=60, env={"PATH": f"{tmp_path}/bin"})
    assert (tmp_path / "running").read_text() == "new"


# --- the web front (automation/web-front.conf) -------------------------------------------------

def lines(first: str, last: str, etc: Path) -> str:
    """The recipe from the line that starts with `first` to the one that ends with `last`, with /etc moved to `etc`."""
    text = (ROOT / "Makefile").read_text().split("\n")
    start = next(i for i, line in enumerate(text) if line.startswith("\t" + first))
    stop = next(i for i, line in enumerate(text) if i >= start and line.endswith(last))
    cut = "\n".join(line.removeprefix("\t").replace("$$", "$") for line in text[start:stop + 1])
    return "set -e; \\\n" + cut.replace(" -o root -g root", "").replace("/etc/", f"{etc}/") + "\ntrue\n"


def certificate(where: Path, name: str, issuer: str) -> None:
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                    "-subj", f"/CN={issuer}", "-keyout", where / f"{name}.key", "-out", where / f"{name}.crt"],
                   check=True, capture_output=True)


@pytest.mark.skipif(shutil.which("openssl") is None, reason="no openssl")
@pytest.mark.parametrize("before, kept", [(None, False), ("DRAKVUF sandbox internal CA", False), ("Somebody's public CA", True)])
def test_a_certificate_of_the_operators_own_survives_the_next_run(tmp_path, before, kept):
    ours, front = tmp_path / "sandbox_platform/tls", tmp_path / "nginx/tls"
    ours.mkdir(parents=True), front.mkdir(parents=True)
    certificate(ours, "sandbox_web", "DRAKVUF sandbox internal CA")
    if before:
        certificate(front, "web", before)
    old = {p.suffix: p.read_text() for p in front.iterdir()}
    subprocess.run(["bash", "-c", lines("if [ -f /etc/nginx/tls/web.crt ]", "web.key; fi; \\", tmp_path)], check=True, timeout=60)
    for suffix in (".crt", ".key"):
        assert (front / f"web{suffix}").read_text() == (old if kept else {suffix: (ours / f"sandbox_web{suffix}").read_text()})[suffix]


@pytest.mark.parametrize("header, after", [("", "CF-Connecting-IP"), ("X-Forwarded-For", "X-Forwarded-For")])
@pytest.mark.parametrize("public", ["https://sandbox.test", "https://sandbox.test:9000"])
def test_an_api_env_from_before_the_front_is_brought_up_to_date(tmp_path, header, after, public):
    """The file is kept on a second run. An empty header is one login limit for everybody behind a proxy (what the
    operator chose stays), and uploads signed for the store's own port are what the browser blocks."""
    (tmp_path / "sandbox_platform").mkdir()
    env = tmp_path / "sandbox_platform/api.env"
    rest = "JWT_ISSUER=x\nS3_INTERNAL_ENDPOINT=https://192.168.1.12:9000\nTRUSTED_PROXY_ADDRESSES=\n"
    env.write_text(f"{rest}S3_PUBLIC_ENDPOINT={public}\nTRUSTED_CLIENT_IP_HEADER={header}\n")
    line = lines('sed -i -e "s/^TRUSTED_CLIENT_IP_HEADER', "api.env; \\", tmp_path).replace("$(SANDBOX_WEB)", "sandbox.test")
    subprocess.run(["bash", "-c", line], check=True, timeout=60)
    assert env.read_text() == f"{rest}S3_PUBLIC_ENDPOINT=https://sandbox.test\nTRUSTED_CLIENT_IP_HEADER={after}\n"


# --- the object store's unit -------------------------------------------------------------------

def test_the_store_ends_alone_when_it_takes_too_much_memory(tmp_path):
    """Forms made for it took 1 GiB (2026-12-30), on a machine that also runs the database and the API. Swap would only
    put the same off. The unit is what the recipe writes, read as systemd reads it: a name it lacks is no limit."""
    text = (ROOT / "Makefile").read_text().split("\n")
    stop = next(i for i, line in enumerate(text) if "/etc/systemd/system/garage.service" in line)
    start = max(i for i, line in enumerate(text[:stop]) if line.startswith("\tprintf"))
    write = "\n".join(line.removeprefix("\t").replace("$$", "$") for line in text[start:stop + 1])
    subprocess.run(["bash", "-c", write.replace("/etc/systemd/system", str(tmp_path)) + "\ntrue\n"], check=True, timeout=60)
    unit, section = {}, None
    for line in (tmp_path / "garage.service").read_text().splitlines():
        if line.startswith("["):
            section = unit.setdefault(line.strip(), {})
        elif line and not line.startswith("#"):
            name, _, value = line.partition("=")
            section[name] = value
    service = unit["[Service]"]
    assert (service.get("MemoryMax"), service.get("MemorySwapMax")) == ("1G", "0")
    assert (service["Restart"], service["RestartSec"]) == ("always", "5")
    assert {"NoNewPrivileges", "ProtectSystem", "ReadWritePaths", "LimitNOFILE"} <= set(service)


# --- the key of the upload tickets (platform/sandbox_platform/upload_ticket.py) ----------------

def test_nginx_has_the_key_of_the_upload_tickets_before_it_starts_and_after_every_run(tmp_path):
    """Without the file nginx does not start, and with an old key it refuses every upload. provision.sh may have
    written another S3 key, so the file is made again; a run that cannot make it leaves the one that is there."""
    (tmp_path / "sandbox_platform").mkdir(), (tmp_path / "nginx").mkdir()
    env, ours = tmp_path / "sandbox_platform/api.env", tmp_path / "nginx/upload-ticket.conf"
    text = lines("set -a; . /etc/sandbox_platform/api.env", "nginx -t; \\", tmp_path)
    text = text.replace("/opt/platform/src/platform/.venv/bin/python", sys.executable).replace("/opt/platform/src", str(ROOT))
    text = f"nginx() {{ cp {ours} {tmp_path}/started-with; }}\numask 022\n{text}"

    def run() -> int:
        return subprocess.run(["bash", "-c", text], timeout=60, capture_output=True,
                              env={"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"}).returncode

    def made_from(secret: str) -> str:
        return subprocess.run([sys.executable, "-m", "sandbox_platform.upload_ticket"], cwd=ROOT / "platform", check=True,
                              env={"S3_SECRET_KEY": secret, "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True, text=True).stdout

    for secret in ("the-stores-secret-key", "another-secret-key"):
        env.write_text(f"S3_ACCESS_KEY=GK1\nS3_SECRET_KEY={secret}\n")
        assert run() == 0
        assert ours.read_text() == (tmp_path / "started-with").read_text() == made_from(secret)
        assert ours.stat().st_mode & 0o777 == 0o640
        assert secret not in ours.read_text()
    assert made_from("the-stores-secret-key") != made_from("another-secret-key")

    env.write_text("S3_ACCESS_KEY=GK1\n")
    assert run() != 0
    assert ours.read_text() == made_from("another-secret-key")
