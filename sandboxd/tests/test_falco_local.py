"""The corrections of Falco's own rules in sandboxd/data/falco-rules-local, each over records shaped as in test_falco.py.

An exception of Falco's is there to keep a program of the system quiet, and it knows the program by a name that a process gives
itself. Each case is a pair: the sample under that name, which has to be an alert, and the program itself, which must not be.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re

import pytest

from sandboxd.postprocessing.falco import events as E
from sandboxd.postprocessing.falco.engine import Engine
from sandboxd.postprocessing.falco.fields import FieldTable
from sandboxd.postprocessing.falco.rules import RuleSet
from sandboxd.tests.test_falco import LOCAL, USERS, VENDORED, clone, execve, job, libmon, syscall, sysret, usm

PINNED = [VENDORED / "falco_rules.yaml", VENDORED / "falco-incubating_rules.yaml"]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in PINNED), reason="sandboxd/data/falco-rules is not checked out")
SOURCES = ("syscall", "libmon")
WRITE, READ = 0o1101, 0      # O_WRONLY | O_CREAT | O_TRUNC


def loaded(local=True) -> RuleSet:
    rs = RuleSet()
    for path in PINNED + (sorted(LOCAL.glob("*.yaml")) if local else []):
        rs.load_file(path)
    return rs


@functools.lru_cache(maxsize=1)
def ready():
    rs, tables = loaded(), {source: FieldTable(source, USERS, ()) for source in SOURCES}
    rs.compile(tables)
    return rs, tables


def alerts(tmp_path, *records) -> set:
    """The rules that match in process 100, which systemd's child 50 started. `records` as (plugin, record)."""
    logs = {plugin: [r for p, r in records if p == plugin] for plugin in ("procmon", "syscall", "sysret", "libmon", "unixsocketmon")}
    d = job(tmp_path, procmon=logs["procmon"], syscalls=logs["syscall"], sysrets=logs["sysret"], libmons=logs["libmon"])
    (d / "unixsocketmon.log").write_text("".join(json.dumps(r) + "\n" for r in logs["unixsocketmon"]))
    rs, tables = ready()
    engine = Engine(rs, tables, max_alerts=50)
    trace = E.Trace(d, E.TraceConfig(users=USERS), engine.event_types("syscall"), engine.event_types("libmon"), E.sample_scope(d))
    return {alert["rule"] for alert in engine.run(trace).alerts}


# --- records ---------------------------------------------------------------------------------------------------------------

def program(image, args="", file=None, argv0=None, pid=100, ppid=50, uid=0x10, user=0, **more) -> list:
    """An exec of `image`; of a script, `file`, when the kernel runs its interpreter."""
    rec = execve(uid, pid, ppid, image, f"{argv0 or file or image} {args}".strip(), user=user)
    return [("procmon", {**rec, "FileName": file or image, "Cwd": "/", **more})]


def call(method, nr, ret, thread, uid=0x20, user=0, pid=100, **args) -> list:
    return [("syscall", {**syscall(uid, pid, 50, method, nr, thread=thread, **args), "UserId": user}),
            ("sysret", sysret(uid + 1, pid, 50, method, nr, ret))]


def opened(path, flags, thread, uid=0x20) -> list:
    return call("openat", 257, 3, thread, uid, dirfd="0xffffff9c", pathname=path, flags=hex(flags), mode="0x1a4")


# --- the pinned rules ------------------------------------------------------------------------------------------------------

def test_what_is_replaced_is_still_what_was_read():
    """After an update of the submodule: read what the rule, macro or list says now, and drop the correction or renew it."""
    pinned = loaded(local=False)
    items = {"rule": {name: rule.condition for name, rule in pinned.rules.items()}, "macro": pinned.macros,
             "list": {name: json.dumps(items) for name, items in pinned.lists.items()}}
    seen = 0
    for path in LOCAL.glob("*.yaml"):
        text = path.read_text()
        said = {(kind, name): digest for digest, kind, name in re.findall(
            r"^# Instead of falcosecurity's, sha256\n# ([0-9a-f]{64})\.\n- (rule|macro|list): (.+)$", text, re.M)}
        for kind, name in re.findall(r"^- (rule|macro|list): (.+)$", text, re.M):
            if (kind, name) not in said:
                assert name not in items[kind], f"{path.name}: {kind} {name!r} replaces falcosecurity's and does not say so"
                continue
            seen += 1
            assert name in items[kind], f"{kind} {name!r} is not falcosecurity's any more"
            now = hashlib.sha256(" ".join(items[kind][name].split()).encode()).hexdigest()
            assert now == said[kind, name], f"falcosecurity has changed the {kind} {name!r}"
    assert seen


def test_a_correction_leaves_every_rule_working():
    rs, before = loaded(), loaded(local=False)
    for each in (rs, before):
        each.compile({source: FieldTable(source, USERS, ()) for source in SOURCES})
    assert not {rule.name: rule.reason for rule in rs.rules.values() if rule.status == "unsupported"}
    for name, rule in before.rules.items():
        now = rs.rules[name]
        assert (now.output, now.priority, now.tags, now.status) == (rule.output, rule.priority, rule.tags, rule.status)
        assert now.event_types >= rule.event_types


# --- a name is not a program -----------------------------------------------------------------------------------------------

SHADOW, KEYS = "/etc/shadow", "/root/.ssh/authorized_keys"
SENSITIVE, SHELL_CONFIG = "Read sensitive file untrusted", "Modify Shell Configuration File"
SSH_READ, SSH_KEYS = "Read ssh information", "Adding ssh keys to authorized_keys"
ATTACH, TRACEME = "PTRACE attached to process", "PTRACE anti-debug attempt"
SETUID, USERS_RULE, BPF = "Non sudo setuid", "User mgmt binaries", "BPF Program Not Profiled"
HISTORY, DEV, SETNS, SUID_BIT = "Delete or rename shell history", "Create files below dev", "Change thread namespace", "Set Setuid or Setgid bit"


def traced(request, thread) -> list:
    asked, returned = call("ptrace", 101, 0, thread, request=hex(request))
    return [("syscall", {**asked[1], "pid": "0x64"}), returned]


def setuid(thread) -> list:
    return [("syscall", {**syscall(0x20, 100, 50, "setuid", 105, thread=thread), "uid": "0x8"}),
            ("sysret", sysret(0x21, 100, 50, "setuid", 105, 0))]


SAMPLE = program("/tmp/x")
NAMED = [
    (SENSITIVE, SAMPLE + opened(SHADOW, READ, "sshd")),
    (SENSITIVE, SAMPLE + opened("/etc/pam.d/common-auth", READ, "cron")),
    (SENSITIVE, SAMPLE + opened(SHADOW, READ, "<NA>")),
    (SENSITIVE, program("/tmp/sudo") + opened(SHADOW, READ, "sudo")),
    # A script of the sample's: the interpreter is the system's, and is no sshd
    (SENSITIVE, program("/usr/bin/bash", "/tmp/sshd", file="/tmp/sshd", argv0="/bin/bash") + opened(SHADOW, READ, "sshd")),
    (SENSITIVE, program("/usr/bin/perl", "/tmp/adduser", file="/tmp/adduser", argv0="/usr/bin/perl") + opened(SHADOW, READ, "adduser")),
    (SENSITIVE, program("/usr/bin/python3.12", "/tmp/s.py", argv0="python3") + opened(SHADOW, READ, "sshd")),
    (SHELL_CONFIG, SAMPLE + opened("/root/.bashrc", WRITE, "bash")),
    (SSH_READ, SAMPLE + opened("/root/.ssh/id_rsa", READ, "ssh")),
    (SSH_KEYS, SAMPLE + opened(KEYS, WRITE, "ssh-keygen")),
    (ATTACH, SAMPLE + traced(16, "<NA>")),
    (TRACEME, SAMPLE + traced(0, "N/A")),
    (SETUID, program("/tmp/x", user=1000) + setuid("exe")),
    (SETUID, program("/tmp/x", user=1000) + setuid("runc:x")),
    (SETUID, program("/tmp/x", user=1000) + setuid("sudo")),
    (BPF, SAMPLE + call("bpf", 321, 5, "bpftool", cmd="0x5")),
    (HISTORY, SAMPLE + call("unlink", 87, 0, "exe", pathname="/root/.bash_history")),
    (DEV, SAMPLE + opened("/dev/.x", WRITE, "blkid")),
    (SETNS, SAMPLE + call("setns", 308, 0, "runc", fd="0x3", nstype="0x0")),
    (SUID_BIT, SAMPLE + call("chmod", 90, 0, "kubelet", pathname="/tmp/y", mode="0x9ed")),
]
# useradd, of a parent that calls itself cron
CHILD = [("procmon", clone(0x18, 100, 50, 101))] + program("/usr/sbin/useradd", "-m eve", pid=101, ppid=100, uid=0x30)
NAMED += [(USERS_RULE, program("/tmp/cron") + CHILD), (USERS_RULE, program("/tmp/run-parts") + CHILD)]

SYSTEM = [
    (SENSITIVE, program("/usr/sbin/sshd", "-D") + opened(SHADOW, READ, "sshd")),
    (SENSITIVE, program("/usr/lib/polkit-1/polkit-agent-helper-1", "user") + opened(SHADOW, READ, "polkit-agent-he")),
    (SENSITIVE, program("/usr/bin/sudo", "id") + opened("/etc/sudoers.d/x", READ, "sudo")),
    (SENSITIVE, program("/usr/bin/dash", "-c x", file="/bin/sh", argv0="sh") + opened(SHADOW, READ, "sh")),
    (SENSITIVE, program("/usr/sbin/xtables-nft-multi", "-L", file="/usr/sbin/iptables") + opened(SHADOW, READ, "iptables")),
    (SENSITIVE, program("/usr/bin/perl", "-w /usr/sbin/pam-auth-update --package", file="/usr/sbin/pam-auth-update", argv0="/usr/bin/perl")
     + opened("/etc/pam.d/common-auth", READ, "pam-auth-update")),
    (SENSITIVE, program("/usr/bin/perl", "-T /usr/sbin/adduser --system x", file="/usr/sbin/adduser", argv0="/usr/bin/perl")
     + opened(SHADOW, READ, "adduser")),
    (SENSITIVE, program("/usr/bin/python3.12", "/usr/bin/unattended-upgrade", file="/usr/bin/unattended-upgrade", argv0="/usr/bin/python3")
     + opened("/etc/pam.d/other", READ, "unattended-upgr")),
    (SHELL_CONFIG, program("/usr/bin/bash") + opened("/root/.bash_history", WRITE, "bash")),
    (SSH_READ, program("/usr/bin/ssh", "host") + opened("/root/.ssh/id_rsa", READ, "ssh")),
    (SSH_KEYS, program("/usr/bin/ssh-keygen") + opened(KEYS, WRITE, "ssh-keygen")),
    (SETUID, program("/usr/bin/sudo", "id", user=1000) + setuid("sudo")),
    (SETUID, program("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", user=1000) + setuid("dbus-daemon-lau")),
    (BPF, program("/usr/lib/systemd/systemd", "--user") + call("bpf", 321, 5, "systemd", cmd="0x5")),
    (DEV, program("/usr/sbin/blkid") + opened("/dev/.blkid.tab", WRITE, "blkid")),
    (USERS_RULE, program("/usr/sbin/cron", "-f") + CHILD),
    (USERS_RULE, program("/usr/bin/dash", "-e /var/lib/dpkg/info/systemd.postinst configure 255", file="/var/lib/dpkg/info/systemd.postinst",
                         argv0="/bin/sh") + CHILD),
]


@pytest.mark.parametrize("rule,records", NAMED, ids=lambda v: v if isinstance(v, str) else "")
def test_a_name_that_a_process_gives_itself_excepts_it_from_nothing(tmp_path, rule, records):
    assert rule in alerts(tmp_path, *records)


@pytest.mark.parametrize("rule,records", SYSTEM, ids=lambda v: v if isinstance(v, str) else "")
def test_the_program_that_the_exception_is_for_stays_excepted(tmp_path, rule, records):
    assert rule not in alerts(tmp_path, *records)


# --- argv[0], and runc -----------------------------------------------------------------------------------------------------

SHM, FILELESS = "Execution from /dev/shm", "Fileless execution via memfd_create"
MEMFD = "/memfd:x (deleted)"


@pytest.mark.parametrize("rule,records", [
    (SHM, program("/dev/shm/x", argv0="bash")),
    (SHM, program("/dev/shm/x")),
    (FILELESS, program(MEMFD, file="/proc/self/fd/3", argv0="memfd:runc_cloned:/proc/self/exe")),
    (FILELESS, program(MEMFD, file="/tmp/runc", argv0="ls")),
    (FILELESS, program("/tmp/runc") + [("procmon", clone(0x18, 100, 50, 101))]
     + program(MEMFD, file="/proc/self/fd/3", argv0="ls", pid=101, ppid=100, uid=0x30)),
], ids=lambda v: v if isinstance(v, str) else "")
def test_what_runs_from_memory_is_told_by_the_file_and_not_by_argv0_or_a_name(tmp_path, rule, records):
    assert rule in alerts(tmp_path, *records)


def test_a_program_of_the_system_does_not_run_from_memory(tmp_path):
    assert not {SHM, FILELESS} & alerts(tmp_path, *program("/usr/bin/ls", "/dev/shm/x"))


# --- creat() ---------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("rule,path", [
    ("Schedule Cron Jobs", "/etc/cron.d/x"), (SHELL_CONFIG, "/root/.bashrc"), (SSH_KEYS, KEYS), (HISTORY, "/root/.bash_history"),
    ("Clear Log Activities", "/var/log/auth.log"), (DEV, "/dev/.x")])
def test_a_file_that_creat_opens_is_written(tmp_path, rule, path):
    assert rule in alerts(tmp_path, *program("/tmp/x"), *call("creat", 85, 3, "x", pathname=path, mode="0x1a4"))


def test_a_creat_that_fails_or_of_another_file_is_no_alert(tmp_path):
    assert not alerts(tmp_path, *program("/tmp/x"), *call("creat", 85, -13, "x", pathname=KEYS, mode="0x1a4"),
                      *call("creat", 85, 3, "x", 0x30, pathname="/var/lib/app/data", mode="0x1a4"))


# --- UDP -------------------------------------------------------------------------------------------------------------------

UDP = "Unexpected UDP Traffic"


def datagram(remote, port, local=0, method="sendto", nr=44, ret=16) -> list:
    """A send from a socket that is not connected, as unixsocketmon prints it."""
    send = call(method, nr, ret, "x", 0x30, sockfd="0x3", len="0x10")
    return call("socket", 41, 3, "x", domain="0x2", type="0x2", protocol="0x0") + send[:1] + [
        ("unixsocketmon", usm(0x31, 100, 50, "sock_sendmsg", Type="AF_INET", Protocol="UDP", LocalIp="0.0.0.0", LocalPort=local,
                              RemoteIp=remote, RemotePort=port, Connected=0, Size=16))] + [("sysret", {**send[1][1], "EventUID": "0x32"})]


def connected(remote, port, **local) -> list:
    connect = call("connect", 42, 0, "x", 0x30, sockfd="0x3", addrlen="0x10")
    return call("socket", 41, 3, "x", domain="0x2", type="0x2", protocol="0x0") + connect[:1] + [
        ("unixsocketmon", usm(0x31, 100, 50, "connect", Type="AF_INET", Protocol="UDP", RemoteIp=remote, RemotePort=port, **local))
    ] + [("sysret", {**connect[1][1], "EventUID": "0x32"})]


@pytest.mark.parametrize("records", [
    datagram("203.0.113.9", 4444), datagram("203.0.113.9", 4444, method="sendmsg", nr=46), datagram("203.0.113.9", 443),
    datagram("203.0.113.9", 4444, local=53), connected("203.0.113.9", 4444),
    connected("203.0.113.9", 4444, LocalIp="172.16.5.2", LocalPort=53), connected("203.0.113.9", 4444, LocalIp="0.0.0.0", LocalPort=0),
], ids=["sendto", "sendmsg", "to 443", "from 53", "connect", "connect from 53", "connect, not bound"])
def test_udp_to_a_port_of_no_known_service_is_an_alert(tmp_path, records):
    assert UDP in alerts(tmp_path, *program("/tmp/x"), *records)


@pytest.mark.parametrize("records", [
    datagram("1.1.1.1", 53), datagram("203.0.113.9", 123), datagram("127.0.0.1", 8126), datagram("224.0.0.251", 5353),
    datagram("239.255.255.250", 1900), connected("1.1.1.1", 53), connected("127.0.0.1", 4444),
    # getaddrinfo, of a name with several addresses, before the TCP connection
    connected("203.0.113.9", 443), connected("203.0.113.9", 80, LocalIp="0.0.0.0", LocalPort=0), datagram("203.0.113.9", 4444, ret=-101),
], ids=["dns", "ntp", "loopback", "mdns", "ssdp", "dns, connected", "loopback, connected", "https", "http", "failed"])
def test_what_an_ordinary_program_sends_by_udp_is_none(tmp_path, records):
    assert UDP not in alerts(tmp_path, *program("/usr/bin/curl", "https://example.com"), *records)


# --- libmon.yaml -----------------------------------------------------------------------------------------------------------

DLOPEN = "Library loaded from a temporary directory"


def loads(path, cwd="/", image="/tmp/x") -> list:
    return program(image, Cwd=cwd) + [("libmon", libmon(0x20, 100, 50, "dlopen", [f'Path=0x55aa00002000:"{path}"', "Flags=0x2"], 0x7F00))]


@pytest.mark.parametrize("path,cwd", [
    ("/tmp/x.so", "/"), ("//tmp/x.so", "/"), ("/./tmp//x.so", "/"), ("/usr/../tmp/x.so", "/"), ("/var//tmp/x.so", "/"), ("/dev/./shm/x.so", "/"),
    ("./x.so", "/tmp"), ("lib/x.so", "/var/tmp/a"), ("../x.so", "/dev/shm/a"), ("../../tmp/x.so", "/home/u"), ("tmp/x.so", "/"), ("./var/tmp/x.so", "/")])
def test_a_library_in_a_temporary_directory_is_one_however_its_path_is_written(tmp_path, path, cwd):
    assert DLOPEN in alerts(tmp_path, *loads(path, cwd))


@pytest.mark.parametrize("path,cwd", [
    ("/usr/lib/x86_64-linux-gnu/libc.so.6", "/tmp"), ("libGL.so.1", "/tmp"), ("./x.so", "/opt/app"), ("/opt/tmp/x.so", "/"),
    ("/usr/lib/../lib64/x.so", "/"), ("tmp/x.so", "/opt/app"), ("../lib/x.so", "/tmp"), ("/home/u/dev/shm/x.so", "/")])
def test_a_library_elsewhere_is_none(tmp_path, path, cwd):
    assert DLOPEN not in alerts(tmp_path, *loads(path, cwd))


IN_MEMORY = "Anonymous in-memory file created"


def memfd(image, name) -> list:
    return program(image) + [("libmon", libmon(0x20, 100, 50, "memfd_create", [f'Name=0x55aa00002000:"{name}"', "Flags=0x1"], 5))]


def test_the_name_of_a_memfd_excepts_the_desktops_programs_only(tmp_path):
    def seen(n, *made):
        (tmp_path / str(n)).mkdir()
        return IN_MEMORY in alerts(tmp_path / str(n), *memfd(*made))
    assert seen(1, "/tmp/x", "wayland-cursor")
    assert seen(2, "/usr/bin/python3.12", "wayland-cursor")      # a script of the sample's
    assert seen(3, "/usr/bin/update-notifier", "payload")
    assert not seen(4, "/usr/bin/update-notifier", "wayland-cursor")
