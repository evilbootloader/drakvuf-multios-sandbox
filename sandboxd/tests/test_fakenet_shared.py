"""One FakeNet answers the clones of every job (`simulated`), so what one sample can make it hold has a limit.

FakeNet is not in this repository. What runs here are the functions and classes that automation/fakenet-divert-no.patch adds
to it, taken out of the patch. With FakeNet's own listeners around them they ran on loopback on 2026-12-29; the figures are in
the header of the patch, change 9.
"""
from __future__ import annotations

import io
import ipaddress
import os
import queue
import re
import select
import socket
import socketserver
import ssl
import subprocess
import textwrap
import threading
import time
import types
from pathlib import Path

import pytest

from sandboxd import config

ROOT = Path(__file__).resolve().parents[2]
PATCH = (ROOT / "automation" / "fakenet-divert-no.patch").read_bytes().decode()


def after(file: str) -> list[str]:
    """The lines of FakeNet's `listeners/<file>` that the patch shows, as they are with it."""
    section = re.search(rf"^\+\+\+ b/fakenet/listeners/{re.escape(file)}\n(.*?)(?=^diff |\Z)", PATCH, re.M | re.S)
    return [line[1:].rstrip("\r") for line in section[1].split("\n") if line[:1] in ("+", " ")] if section else []


def piece(file: str, first: str):
    """The function or class that begins with the line `first`, over the constants of its file."""
    lines = after(file)
    at = next((i for i, line in enumerate(lines) if line.strip().startswith(first)), None)
    assert at is not None, f"the patch leaves FakeNet's {file} without `{first}`: nothing there has a limit"
    indent = len(lines[at]) - len(lines[at].lstrip())
    end = next((i for i in range(at + 1, len(lines)) if lines[i].strip() and len(lines[i]) - len(lines[i].lstrip()) <= indent),
               len(lines))
    names = {"os": os, "queue": queue, "select": select, "socket": socket, "socketserver": socketserver, "ssl": ssl,
             "threading": threading, "time": time, "Path": Path}
    exec("\n".join(line for line in lines if re.match(r"[A-Z_]+ = ", line)), names)
    exec(textwrap.dedent("\n".join(lines[at:end])), names)
    return names[re.match(r"(?:def|class) (\w+)", first)[1]], names


def test_a_client_waits_for_a_listener_that_is_behind():
    """And not in FakeNet's memory: one connection made it 126 MiB larger in 8 s."""
    client_has_data, names = piece("ProxyListener.py", "def client_has_data")
    waiting = queue.Queue(names["QUEUED"])
    client, conn = socket.socketpair()
    alive = True
    listener = types.SimpleNamespace(is_alive=lambda: alive)
    with client, conn:
        client.setblocking(False)

        def relay(rounds: int) -> int:
            """The loop of the proxy's handler, with nobody at the other end of the queue."""
            read = 0
            for _ in range(rounds):
                try:
                    client.send(b"A" * 65536)
                except BlockingIOError:
                    pass
                if client_has_data(conn, waiting, listener):
                    data = conn.recv(1024)
                    waiting.put(data, timeout=5)
                    read += len(data)
            return read

        assert relay(300) == names["QUEUED"] * 1024
        waiting.get()
        assert relay(10) == 1024, "it goes on when the listener has taken a piece"
        # The listener has closed: a client that sends on is read as before, or its thread would never see it close
        alive = False
        assert relay(300) == 300 * 1024
        assert waiting.qsize() <= 1
        client.close()
        while client_has_data(conn, waiting, listener) and conn.recv(65536):
            pass
        assert conn.recv(1) == b""


def test_datagrams_without_an_answer_are_bounded_for_each_client():
    """Each kept a thread and a socket for ever, and the raw listener answers none."""
    server_class, names = piece("ProxyListener.py", "class ThreadedUDPServer")
    limit, answered, served = names["UDP_WAITING"], threading.Event(), []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            served.append(self.client_address[0])
            answered.wait(30)

    def until(count: int) -> int:
        end = time.time() + 10
        while len(served) < count and time.time() < end:
            time.sleep(.01)
        time.sleep(.2)
        return len(served)

    with server_class(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, args=(.01,), daemon=True).start()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as one, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.bind(("127.0.0.2", 0))
            for _ in range(3 * limit):
                one.sendto(b"beacon", server.server_address)
                time.sleep(.001)
            assert until(limit) == limit
            other.sendto(b"of another job", server.server_address)
            assert until(limit + 1) == limit + 1 and served[-1] == "127.0.0.2"
            answered.set()
            end = time.time() + 10
            while server.waiting and time.time() < end:
                time.sleep(.01)
            one.sendto(b"later", server.server_address)
            assert until(limit + 2) == limit + 2, "a client that waited is served again"
        server.shutdown()


def test_a_clone_that_is_gone_is_noticed():
    server_class, _ = piece("ProxyListener.py", "class ThreadedTCPServer")
    with server_class(("127.0.0.1", 0), socketserver.BaseRequestHandler) as server:
        with socket.create_connection(server.server_address):
            sock, _ = server.get_request()
            with sock:
                assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
                idle, every, times = (sock.getsockopt(socket.IPPROTO_TCP, o)
                                      for o in (socket.TCP_KEEPIDLE, socket.TCP_KEEPINTVL, socket.TCP_KEEPCNT))
                assert idle + every * times <= 120, "the kernel's own figures are two hours and more"


def test_only_the_start_of_a_request_body_is_kept():
    read_body, names = piece("HTTPListener.py", "def read_body")
    kept, body = names["BODY_KEPT"], os.urandom(300_000)

    def ask(length: int, sent: bytes) -> tuple[bytes, int]:
        rfile = io.BytesIO(sent)
        return read_body(types.SimpleNamespace(rfile=rfile), length), rfile.tell()

    assert ask(len(body), body) == (body[:kept], len(body)), "read to its end, or the client gets no answer"
    assert ask(1000, body) == (body[:1000], 1000)
    assert ask(0, body) == ask(-1, body) == (b"", 0)
    assert ask(5000, b"closed early") == (b"closed early", 12)


@pytest.mark.parametrize("cut", range(1, 6))
def test_a_mail_ends_where_it_ends_and_only_its_start_is_kept(cut):
    read_mail, names = piece("SMTPListener.py", "def read_mail")
    line, dot = b"A" * 62 + b"\r\n", b"\r\n.\r\n"
    mail = line * 5000
    parts = [*(mail[i:i + 4096] for i in range(0, len(mail), 4096)), dot[:cut], dot[cut:], b"QUIT\r\n"]
    request = types.SimpleNamespace(recv=lambda n: parts.pop(0))
    kept = read_mail(types.SimpleNamespace(request=request))
    assert parts in ([b"QUIT\r\n"], [b"", b"QUIT\r\n"]), "it stopped at the dot"
    assert mail.startswith(kept) and names["MAIL_KEPT"] <= len(kept) <= names["MAIL_KEPT"] + 4096


def test_server_names_do_not_fill_the_disk(tmp_path):
    """A sample can ask for a new one with every connection, and each left a certificate and a key."""
    names_class, _ = piece("ssl_utils/__init__.py", "class KnownNames")
    sni_callback, names = piece("ssl_utils/__init__.py", "def sni_callback")
    made, loaded = [], []

    class Context:
        options = 0

        def load_cert_chain(self, certfile, keyfile):
            assert Path(certfile).exists() and Path(keyfile).exists()
            loaded.append(Path(certfile).stem)

    class Wrapper(names_class):
        CN, ca_cert, ca_key = "fakenet.flare", "", ""
        logger = types.SimpleNamespace(warning=lambda *a: None)

        def create_cert(self, cn, *_ca):
            files = [tmp_path / f"{cn}.crt", tmp_path / f"{cn}.key"]
            if not files[0].exists() or not files[1].exists():
                made.append(cn)
                for f in files:
                    f.write_text("")
                    os.utime(f, (len(made), len(made)))
            return tuple(map(str, files))

    names["ssl"] = types.SimpleNamespace(SSLContext=lambda _p: Context(), PROTOCOL_TLS=0, OP_NO_TLSv1=0, OP_NO_TLSv1_1=0)
    wrapper = Wrapper()
    wrapper.create_cert(wrapper.CN)
    for i in range(names_class.NAMES_KEPT + 100):
        sni_callback(wrapper, types.SimpleNamespace(), f"c{i}.example", None)
    left = {f.stem for f in tmp_path.iterdir()}
    assert len(left) == names_class.NAMES_KEPT + 1
    assert wrapper.CN in left, "the certificate everything is signed with stays"
    assert "c0.example" not in left and f"c{i}.example" in left
    sni_callback(wrapper, types.SimpleNamespace(), "c0.example", None)
    assert loaded[-1] == "c0.example", "a name that was forgotten is made again"


def test_the_unit_takes_packets_of_clones_and_of_no_one_else():
    """FakeNet starts at boot, on every address, and the rules that hide its ports come with sandboxd, by hand. Read as
    systemd.resource-control(5) has it: an address in IPAddressAllow= passes, then one in IPAddressDeny= does not."""
    lists = {"Allow": [], "Deny": []}
    for line in (ROOT / "automation" / "fakenet.service").read_text().splitlines():
        if m := re.fullmatch(r"IPAddress(Allow|Deny)=(.*)", line):
            for word in m[2].split():
                lists[m[1]] += {"any": ["0.0.0.0/0", "::/0"], "localhost": ["127.0.0.0/8", "::1/128"]}.get(word, [word])

    def passes(address: str) -> bool:
        ip = ipaddress.ip_address(address)
        allowed, denied = ([ip in ipaddress.ip_network(net) for net in lists[name]] for name in ("Allow", "Deny"))
        return any(allowed) or not any(denied)

    assert [a for a in ("192.168.1.10", "10.0.0.7", "8.8.8.8", "fe80::1") if passes(a)] == []
    assert passes("127.0.0.1"), "the proxy hands every connection on over the loopback"
    assert all(passes(f"{config.SUBNET_PREFIX}.{vlan}.{host}") for vlan in (1, 128) for host in (1, 2, 254))


def test_the_install_counts_every_change():
    """`patch --forward` skips a file it finds partly patched, and says so where nobody looks. Each count `make sandboxd` asks
    for is one the patch makes, with grep's own reading of the pattern."""
    recipe = subprocess.run(["make", "-C", str(ROOT), "-n", "sandboxd", "VMADDR=10.0.0.2/24"], capture_output=True, text=True, check=True).stdout
    checks = re.findall(r'^test "\$\(grep -c "(.*)" "\$SP/fakenet/listeners/(.*?)"\)" -eq (\d+); \\$', recipe, re.M)
    assert {file for _, file, _ in checks} == set(re.findall(r"^\+\+\+ b/fakenet/listeners/(\S+)$", PATCH, re.M))
    for pattern, file, count in checks:
        found = subprocess.run(["grep", "-c", pattern], input="\n".join(after(file)), capture_output=True, text=True)
        assert found.stdout.strip() == count, (pattern, file)
