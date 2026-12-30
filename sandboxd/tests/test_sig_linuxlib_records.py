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


# --- addresses and DNS names -------------------------------------------------------------------------------------------

def query(name: list, qtype=1, number=7):
    return number.to_bytes(2, "big") + b"\1\0\0\1\0\0\0\0\0\0" + b"".join(bytes([len(x)]) + x for x in name) + b"\0" + bytes([0, qtype, 0, 1])


@pytest.mark.parametrize("v6", [False, True])
def test_an_ipv4_peer_of_an_ipv6_socket(tmp_path, fresh_loader, v6):
    trace = Trace()
    for i in range(12):
        ip = ("8.8.8.8", "1.1.1.1", "9.9.9.9")[i % 3]
        sends(trace, query([b"c2", b"example", b"org"], number=i), 53, ip=f"::ffff:{ip}" if v6 else ip, protocol="UDP",
              kind="AF_INET6" if v6 else "AF_INET")
    found = run(trace, tmp_path)
    assert found["linux_dns_resolver_rotation"]["data"][0]["examples"] == ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
    assert found["linux_hardcoded_dns_resolver"]["data"][0]["public_resolver"] is True


def test_kinds_of_mapped_addresses(tmp_path, fresh_loader):
    Trace().run(tmp_path)
    from modules.signatures.drakvuf_utils import ip_kind
    assert [ip_kind(a) for a in ("::ffff:8.8.8.8", "::FFFF:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.1.1", "::ffff:0.0.0.0", "::1", "::",
                                 "2606:4700::1111", "fe80::1", "fd00::1", "8.8.8.8", "x")] == \
        ["public", "loopback", "private", "linklocal", "unspecified", "loopback", "unspecified", "public", "linklocal", "private", "public", None]


def test_a_tunnel_of_labels_with_any_byte(tmp_path, fresh_loader):
    trace = Trace()
    for i in range(16):
        sends(trace, query([bytes(range(0x80 + i, 0xa0 + i)), b"t", b"example"]), 53, protocol="UDP")
    [entry] = run(trace, tmp_path)["linux_dns_tunneling"]["data"]
    assert entry["domain"] == "t.example" and entry["distinct_subdomains"] == 16 and entry["examples"][0].startswith("\\128\\129")


def test_control_a_name_of_a_service_with_a_blank(tmp_path, fresh_loader):
    trace = Trace(image="/usr/bin/avahi-browse")
    for i in range(20):
        sends(trace, query([b"My Printer", b"_ipp", b"_tcp", b"local"], qtype=12), 5353, ip="224.0.0.251", protocol="UDP")
    assert run(trace, tmp_path) == {}


# --- descriptors ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("command", ["0x0", "0x406"], ids=["F_DUPFD", "F_DUPFD_CLOEXEC"])
@pytest.mark.parametrize("accepted", [False, True], ids=["reverse", "bind"])
def test_a_shell_over_a_socket_copied_with_fcntl(tmp_path, fresh_loader, command, accepted):
    trace = Trace()
    if not accepted:
        trace.socketmon("connect", Type="AF_INET", Protocol="TCP", RemoteIp="6.6.6.6", RemotePort=4444)
    trace.syscall("socket", domain="0x2", type="0x1", protocol="0x0", ret="0x3")
    NR.setdefault("accept", 43)
    if accepted:
        trace.syscall("accept", sockfd="0x3", ret="0x3")
    else:
        trace.syscall("connect", sockfd="0x3", addr="0x1", addrlen="0x10")
    for fd in (0, 1, 2):
        trace.syscall("close", fd=hex(fd))
        trace.syscall("fcntl", fd="0x3", cmd=command, ret=hex(fd))
    trace.exec(trace.pid, "/bin/sh -i", "/bin/sh")
    assert ("linux_bind_shell" if accepted else "linux_reverse_shell") in run(trace, tmp_path)


def test_control_other_commands_of_fcntl_copy_nothing(tmp_path, fresh_loader):
    """F_GETFD, F_SETFD, F_GETFL return a small number too."""
    trace = Trace()
    trace.syscall("socket", domain="0x2", type="0x1", protocol="0x0", ret="0x3")
    for ret, command in ((0, "0x2"), (1, "0x1"), (2, "0x3")):
        trace.syscall("fcntl", fd="0x3", cmd=command, ret=hex(ret))
    trace.exec(trace.pid, "/bin/sh -i", "/bin/sh")
    assert not {"linux_reverse_shell", "linux_bind_shell"} & set(run(trace, tmp_path))


# --- a file by its history --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("decoy", ["mv /tmp/evil /nonexistent/x", "mv /tmp/evil /tmp/other"])
def test_an_mv_that_moved_nothing(tmp_path, fresh_loader, decoy):
    trace = Trace()
    trace.syscall("chmod", pathname="/tmp/evil", mode="0x1ed", filetracer={"FileName": "/tmp/evil"})
    execs(trace, trace.pid, "/usr/bin/mv", decoy)
    trace.syscall("rename", ret="0xfffffffffffffffe", oldpath="/tmp/evil", newpath=decoy.split()[-1],
                  filetracer={"FileName": "/tmp/evil", "newpath": decoy.split()[-1]})
    execs(trace, trace.pid, "/tmp/evil", "/tmp/evil")
    assert run(trace, tmp_path)["linux_chmod_then_exec"]["data"][0]["executed"] == "/tmp/evil"


@pytest.mark.parametrize("traced", [True, False])
def test_control_an_mv_that_did(tmp_path, fresh_loader, traced):
    trace = Trace()
    trace.syscall("chmod", pathname="/tmp/a", mode="0x1ed", filetracer={"FileName": "/tmp/a"})
    execs(trace, trace.pid, "/usr/bin/mv", "mv /tmp/a /tmp/b")
    if traced:
        renames(trace, "/tmp/a", "/tmp/b")
    execs(trace, trace.pid, "/tmp/b", "/tmp/b")
    assert [d["executed"] for d in run(trace, tmp_path)["linux_chmod_then_exec"]["data"] if "executed" in d] == ["/tmp/b"]


# --- emptied files -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, signature", [("/var/log/auth.log", "linux_log_tampering"), ("/root/.bash_history", "linux_shell_history_tampering")])
def test_a_file_emptied_with_creat(tmp_path, fresh_loader, path, signature):
    trace = Trace()
    trace.syscall("creat", ret="0x3", pathname=path, mode="0x1a4", filetracer={"FileName": path, "mode": "420"})
    [entry] = [d for d in run(trace, tmp_path)[signature]["data"] if "file" in d]
    assert (entry["file"], entry["operation"]) == (path, "truncate")


# --- evidence ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("count, more", [(50, []), (51, [1]), (180, [130])])
def test_evidence_says_what_it_does_not_list(tmp_path, fresh_loader, count, more):
    """A list of fifty decoys looked like all there was."""
    trace = Trace()
    for i in range(count - 1):
        writes(trace, f"/etc/cron.d/a{i}")
        trace.open(f"/etc/cron.d/a{i}", ret="0x5")
        trace.syscall("read", fd="0x5", buf="0x1", count="0x5", ret="0x5")
        trace.syscall("write", fd="0x4", buf="0x1", count="0x5", ret="0x5")
        trace.syscall("unlink", pathname=f"/etc/cron.d/a{i}", filetracer={"FileName": f"/etc/cron.d/a{i}"})
    writes(trace, "/etc/cron.d/last")
    trace.open("/etc/cron.d/last", ret="0x5")
    trace.syscall("read", fd="0x5", buf="0x1", count="0x5", ret="0x5")
    trace.syscall("write", fd="0x4", buf="0x1", count="0x5", ret="0x5")
    trace.syscall("unlink", pathname="/etc/cron.d/last", filetracer={"FileName": "/etc/cron.d/last"})
    results = trace.run(tmp_path)
    found = matched(results)
    for signature in ("linux_persistence_cron", "drops_files", "writes_files", "reads_files", "deletes_files"):
        assert [d["not_listed"] for d in found[signature]["data"] if "not_listed" in d] == more, signature
    assert "last" not in json.dumps(found["drops_files"]["data"]) or not more


# --- the file systems in memory --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("path, drops, deletes", [
    ("/dev/shm/payload", True, True), ("/run/user/1000/x", True, True), ("/run/user/1000/dconf/x", True, True),
    ("/dev/shm/sem.Xy12", True, False),                         # sem_open: made under one name, linked, unlinked
    ("/run/user/1000/dconf/user", False, False), ("/dev/null", False, False), ("/proc/self/oom_score_adj", False, False),
])
def test_files_kept_in_memory_are_files(tmp_path, fresh_loader, path, drops, deletes):
    trace = Trace()
    writes(trace, path)
    trace.syscall("write", fd="0x4", buf="0x1", count="0x5", ret="0x5")
    trace.syscall("unlink", pathname=path, filetracer={"FileName": path})
    found = matched(trace.run(tmp_path))
    assert [name in found for name in ("drops_files", "writes_files", "deletes_files")] == [drops, drops, deletes]


# --- one file by another name (linux_paths looks names up since 2026-12-29) ---------------------------------------------------------

@pytest.mark.parametrize("name", ["/proc/self/root{}", "/tmp/e{}"], ids=["proc", "link"])
def test_a_signature_of_paths_knows_a_file_by_another_name(tmp_path, fresh_loader, name):
    trace = Trace()
    trace.syscall("symlink", target="/", linkpath="/tmp/e")
    writes(trace, name.format("/etc/cron.d/x"))
    trace.open(name.format("/proc/60/mem"))
    found = run(trace, tmp_path)
    assert found["linux_persistence_cron"]["data"][0]["file"] == "/etc/cron.d/x"
    assert "linux_process_memory_read" in found
