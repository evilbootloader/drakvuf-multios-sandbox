"""FakeNet's FTP server connects to no address a sample names (F-bfa26db1c3).

Until 2026-12-29 `PORT 127,0,0,1,p1,p2` was a connection from FakeNet to that port of Dom0's loopback, where the consoles of
the clones are: behind FakeNet's proxy every client IS 127.0.0.1, so pyftpdlib's check of the address allowed exactly that one.

Neither FakeNet nor pyftpdlib is in this repository. What runs here is the code of the patch over a stand-in for
pyftpdlib's handler: `ftp_PORT` and `ftp_EPRT` end in `_make_eport`, whose check and whose connection are pyftpdlib 2.2.0's
(pyftpdlib/handlers/ftp/control.py:1189).
"""
from __future__ import annotations

import re
import socket
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


class Handler:
    """pyftpdlib's FTPHandler, as far as the active mode goes."""

    remote_ip = "127.0.0.1"         # the proxy's, for every client

    def __init__(self):
        self.replies = []

    def respond_w_warning(self, reply):
        self.replies.append(reply)

    def active_dtp(self, ip, port, handler):
        return socket.create_connection((ip, port), timeout=5)

    def _make_eport(self, ip, port):
        if ip != self.remote_ip:
            return self.respond_w_warning(f"501 Rejected data connection to foreign address {ip}:{port}.")
        self.active_dtp(ip, port, self).close()
        self.replies.append("200 Active data connection established.")

    def ftp_PORT(self, line):
        *ip, high, low = line.split(",")
        self._make_eport(".".join(ip), int(high) * 256 + int(low))

    def ftp_EPRT(self, line):
        _, ip, port = line.split(line[0])[1:-1]
        self._make_eport(ip, int(port))


def patched(name: str) -> type:
    """One of FakeNet's two handlers, as the patch leaves it, over `Handler`."""
    patch = (ROOT / "automation" / "fakenet-divert-no.patch").read_bytes().decode()
    section = re.search(r"^\+\+\+ b/fakenet/listeners/FTPListener\.py\n(.*?)^diff ", patch, re.M | re.S)
    assert section, "the patch leaves FakeNet's FTP server as it is: PORT connects to the port a sample names"
    made = {"FTPHandler": Handler, "TLS_FTPHandler": Handler}
    for hunk in re.split(r"^@@.*\n", section[1], flags=re.M)[1:]:
        after = "\n".join(line[1:] for line in hunk.splitlines() if not line.startswith("-"))
        # From the first class to the end, which is the `def` line of a method that is not changed
        exec(after[re.search(r"^class ", after, re.M).start():].rstrip() + "\n        pass\n", made)
    return made[name]


@pytest.fixture
def console():
    with socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(0.3)
        yield server


@pytest.mark.parametrize("name", ["FakeFTPHandler", "TLS_FakeFTPHandler"])
@pytest.mark.parametrize("command", ["PORT", "EPRT"])
def test_a_sample_opens_no_connection_on_dom0s_loopback(console, name, command):
    port = console.getsockname()[1]

    def ask(handler, ip) -> str:
        line = f"{ip.replace('.', ',')},{port // 256},{port % 256}" if command == "PORT" else f"|1|{ip}|{port}|"
        getattr(handler, f"ftp_{command}")(line)
        return handler.replies[-1]

    # The control: unpatched, it is what the finding says
    assert ask(Handler(), "127.0.0.1").startswith("200")
    console.accept()[0].close()

    handler = patched(name)()
    refused, foreign = ask(handler, "127.0.0.1"), ask(handler, "172.16.3.2")
    with pytest.raises(TimeoutError):
        console.accept()
    # The words are those of any other address, before and after: a sample has nothing new to tell this host by
    assert refused == foreign.replace("172.16.3.2", "127.0.0.1")
    assert foreign == ask(Handler(), "172.16.3.2")


def test_a_pyftpdlib_that_goes_another_way_fails_and_does_not_connect(console):
    handler = patched("FakeFTPHandler")()
    with pytest.raises(TypeError):
        handler.active_dtp("127.0.0.1", console.getsockname()[1], handler)


def test_the_install_counts_both_handlers():
    """`patch --forward` skips a file it finds partly patched, and says so where nobody looks. Read from what make gives the
    shell: with an unbalanced parenthesis in the pattern make joined every line after it, and the first `#` ended the
    installation there."""
    check = 'grep -c "NoActiveMode, "'
    recipe = subprocess.run(["make", "-C", str(ROOT), "-n", "sandboxd"], capture_output=True, text=True, check=True).stdout
    [line] = [line for line in recipe.splitlines() if check in line]
    count = re.fullmatch(r'test "\$\(grep -c "NoActiveMode, " "\$SP/fakenet/listeners/FTPListener\.py"\)" -eq (\d+); \\', line)
    assert count, line[:200]
    patch = (ROOT / "automation" / "fakenet-divert-no.patch").read_bytes().decode()
    added = [line for line in patch.splitlines() if line.startswith("+") and "NoActiveMode, " in line]
    assert len(added) == int(count[1]) == 2
    assert check in (ROOT / "docs" / "runbooks" / "13-verify-egress-modes.md").read_text()
