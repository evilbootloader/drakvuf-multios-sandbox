"""What the shared readers of a Linux trace (drakvuf_utils.py) make of a record: a payload, an address, a DNS name, a descriptor, a
file by its history, an emptied file. Each was silent, or said something else, for one form of a record (audit of 2026-12)."""
from __future__ import annotations

import json

import pytest

from sandboxd.tests.test_cape_signatures_linux import NR, Trace, fresh_loader, matched, needs_tree  # noqa: F401  (a fixture)
from sandboxd.tests.test_package_manager_exemption import execs, renames, run, writes

pytestmark = needs_tree
NR.update({"creat": 85, "fcntl": 72, "process_vm_writev": 311, "truncate": 76, "symlink": 88, "rename": 82})


# --- payloads ----------------------------------------------------------------------------------------------------------

def sends(trace, data, port, ip="9.9.9.1", protocol="TCP", kind="AF_INET", on=None):
    """As unixsocketmon.cpp prints it (is_printable_string, print_message): text where all is printable, in hex otherwise. In
    l-probe2: Size 4, Value "to-b"."""
    end = data.rstrip(b"\0")
    try:
        text = data.decode()
    except UnicodeDecodeError:
        text = None
    printable = text is not None and end[:1] and not any(c < 0x20 and c not in b"\t\r\n" for c in end)
    trace.socketmon("sock_sendmsg", on=on, Type=kind, Protocol=protocol, LocalIp="172.16.1.2", LocalPort=40000, RemoteIp=ip,
                    RemotePort=port, Connected=1, Size=len(data), Value=text.rstrip("\0") if printable else data.hex())


@pytest.mark.parametrize("signature, port, data", [
    ("linux_irc_command_and_control", 6667, b"NICK bot\r\nUSER a b c :d\r\nJOIN #x\r\n"),
    ("linux_exploit_propagation", 80, b"POST /GponForm/diag_Form?images/ HTTP/1.1\r\nHost: 9.9.9.1\r\n\r\n"),
    ("linux_exploit_propagation", 6379, b"CONFIG SET dir /var/spool/cron\r\n"),
    ("linux_cryptominer", 3333, b'{"id":1,"method":"login","params":{"agent":"XMRig/6.21"}}\n'),
    ("linux_cryptominer", 80, b"GET / HTTP/1.1\r\nHost: pool.supportxmr.com\r\n\r\n"),
])
def test_a_payload_that_is_text(tmp_path, fresh_loader, signature, port, data):
    trace = Trace()
    sends(trace, data, port)
    assert signature in run(trace, tmp_path)


def test_control_ordinary_plain_text(tmp_path, fresh_loader):
    trace = Trace(image="/usr/bin/curl")
    for port, data in ((80, b"GET /ubuntu/dists/noble/InRelease HTTP/1.1\r\nHost: archive.ubuntu.com\r\nUser-Agent: Debian APT-HTTP/1.3\r\n\r\n"),
                       (25, b"EHLO me\r\nMAIL FROM:<a@example.org>\r\n"), (21, b"USER anonymous\r\nPASS me@example.org\r\n"),
                       (6379, b"SET key value\r\n"), (9418, b"0032git-upload-pack /project.git\0host=myserver.com\0")):
        sends(trace, data, port)
    assert run(trace, tmp_path) == {}


@pytest.mark.parametrize("data", [b"deadbeef", b"41414141", b"00", b"NICK a", "caf\u00e9".encode(), b"\xde\xad\xbe\xef", b"\0\1", b"AAAA\0\0",
                                  b"a" * 2048, b"\x16\x03\x01" * 600], ids=lambda data: repr(data[:12]))
def test_the_bytes_are_those_that_were_sent(tmp_path, fresh_loader, data):
    """`deadbeef` is a text of eight characters, or four bytes in hex: `size` tells."""
    trace = Trace()
    sends(trace, data, 80)
    record = trace.records[-1]
    trace.run(tmp_path)
    from modules.signatures.drakvuf_utils import payload
    assert payload({"value": record["Value"], "size": record["Size"]}) == (data if record["Value"] == data.hex() else data.rstrip(b"\0"))
    assert payload({"value": data.hex(), "size": str(len(data))}) == data       # a trace of an engine that has hex for all
    # Of a long one the first 2048 are printed (l-probe2 has both), and of one half paged out what could be read
    assert payload({"value": "a" * 2048, "size": 65536}) == b"a" * 2048 and payload({"value": "aa" * 2048, "size": 65536}) == b"\xaa" * 2048
    assert payload({"value": "abcd", "size": 6, "unread": 2}) == b"abcd" and payload({"value": "abcd", "size": 6, "unread": 4}) == b"\xab\xcd"
