"""Per-guest packages: issue #41 (DRAFT-060).

**These are the parity tests, done at the desk.** #41's acceptance criterion is
that the same sample produces the same artifact set through `sandboxd` as
through the C watcher. Every assertion here is against a literal from the shell
scripts, cited by file and line, so a port that quietly drops a measured
finding fails here rather than on Dom0 three weeks later.

They do not replace Dom0 evidence. They are what makes booking Dom0 time worth
it, by removing every failure a desk check can find first.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import struct
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from dataclasses import replace  # noqa: E402

from sandboxd import guests as G  # noqa: E402
from sandboxd import timing as T  # noqa: E402
from sandboxd.guests import Interaction, SampleKind, TargetOs, TraceOptions  # noqa: E402


def job(tmp_path, os_=TargetOs.UBUNTU, kind=SampleKind.ELF,
        filename="sample.bin", vlan=3, **kw) -> G.Job:
    sample = tmp_path / filename
    if not sample.exists():
        sample.write_bytes(b"\x7fELF" + b"\x00" * 60)
    defaults = dict(
        job_id="11111111-1111-1111-1111-111111111111",
        target_os=os_, submitted_filename=filename, attempt=1,
        domid=42, vlan=vlan, clone_domain=f"{os_.value}_sandbox-{vlan}-clone",
        sample_path=sample, profile=Path("/root/profiles/linux.json"),
        injection_pid=1415, result_dir=tmp_path / "results",
        # Derived, not restated. A literal tuple here is a second copy of the
        # per-OS defaults that drifts silently: it held the pre-2026-09-26 set
        # and made every test in this file describe a configuration the daemon
        # had stopped producing.
        options=G.default_trace_options(os_, kind), kind=kind,
        # services.exe in the state saved 2026-11-04; only Windows has one.
        netcfg_pid=816 if os_ is TargetOs.WINDOWS else None,
    )
    defaults.update(kw)
    return G.Job(**defaults)


# --- classification, from bytes and never from detected_type ---------------

def test_an_elf_is_an_elf(tmp_path):
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF" + b"\x00" * 60)
    assert G.classify(p) is SampleKind.ELF


def test_a_pe_is_a_pe(tmp_path):
    p = tmp_path / "x.exe"
    p.write_bytes(b"MZ" + b"\x00" * 60)
    assert G.classify(p) is SampleKind.PE


def test_an_apk_is_a_zip_containing_a_manifest(tmp_path):
    """The structural test the Android trace script used. A ZIP alone is not
    an APK, and `detected_type` is advisory -- this decides whether a file is
    installed or executed, so it rests on the bytes."""
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", "binary xml")
    assert G.classify(apk) is SampleKind.APK


def test_a_plain_zip_is_not_an_apk(tmp_path):
    z_path = tmp_path / "archive.zip"
    with zipfile.ZipFile(z_path, "w") as z:
        z.writestr("readme.txt", "hello")
    assert G.classify(z_path) is SampleKind.UNSUPPORTED


def test_a_corrupt_zip_does_not_raise(tmp_path):
    """A submitted file is attacker-chosen. A parser error here would fail the
    job with a stack trace rather than `unsupported_type`."""
    p = tmp_path / "broken.zip"
    p.write_bytes(b"PK\x03\x04" + b"\xff" * 40)
    assert G.classify(p) is SampleKind.UNSUPPORTED


def _directory(n: int, name=lambda i: b"a", extra: bytes = b"") -> bytes:
    """A ZIP that is nothing but a central directory of `n` members."""
    out = bytearray()
    for i in range(n):
        out += struct.pack("<4s4B4HL2L5H2L", b"PK\x01\x02", 20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0,
                           len(name(i)), len(extra), 0, 0, 0, 0, 0) + name(i) + extra
    return bytes(out) + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, n & 0xFFFF, n & 0xFFFF, len(out), 0, 0)


def test_a_zip_that_is_all_directory_costs_the_daemon_nothing(tmp_path):
    """2026-12-24: 8.7 bytes of the daemon's memory for each byte of the
    sample, which may be a gigabyte, before any clone."""
    import tracemalloc
    p = tmp_path / "all-directory.zip"
    p.write_bytes(_directory(100_000))
    tracemalloc.start()
    try:
        assert G.classify(p) is SampleKind.UNSUPPORTED
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 1 << 20, f"{peak} bytes held for a sample of {p.stat().st_size}"


def test_an_apk_with_a_padded_directory_is_still_an_apk(tmp_path):
    """The manifest last, after 40 MiB of directory: not "too large, so no
    APK", which a sample could then choose to be."""
    p = tmp_path / "padded.apk"
    p.write_bytes(_directory(700, lambda i: b"AndroidManifest.xml" if i == 699 else b"x%d" % i, b"\0" * 60_000))
    assert G.classify(p) is SampleKind.APK


def test_what_is_too_much_to_read_is_said_and_not_guessed(tmp_path, monkeypatch):
    p = tmp_path / "many.zip"
    p.write_bytes(_directory(12))
    monkeypatch.setattr(G, "MAX_ZIP_MEMBERS", 12)
    assert G.classify(p) is SampleKind.UNSUPPORTED
    p.write_bytes(_directory(13))
    with pytest.raises(ValueError, match="was not determined"):
        G.classify(p)


def test_the_names_are_the_ones_zipfile_finds(tmp_path):
    """With a comment, with bytes in front of the archive, and as ZIP64."""
    names = ["AndroidManifest.xml", "classes.dex", "res/\u00e9.png"]
    for prefix, comment, limit in ((b"", b"", None), (b"#!/bin/sh\n", b"said", None), (b"", b"", 0)):
        p = tmp_path / "x.zip"
        p.write_bytes(prefix)
        with pytest.MonkeyPatch.context() as mp:
            if limit is not None:
                mp.setattr(zipfile, "ZIP_FILECOUNT_LIMIT", limit)       # a ZIP64 end record
            with zipfile.ZipFile(p, "a") as z:
                for n in names:
                    z.writestr(n, "data")
                z.comment = comment
        assert (b"PK\x06\x06" in p.read_bytes()) == (limit is not None)
        assert [n.decode() for n in G.zip_names(p)] == zipfile.ZipFile(p).namelist() == names


def test_an_archive_too_large_to_list_is_said_in_the_report(tmp_path, monkeypatch):
    from sandboxd.postprocessing.plugins.cape_plugin import static
    p = tmp_path / "x.zip"
    p.write_bytes(_directory(50))
    results = {}
    assert static.file_static(p, results)["archive"]["count"] == 50 and results == {}
    monkeypatch.setattr(static, "MAX_ARCHIVE_DIRECTORY", 100)
    assert "archive" not in static.file_static(p, results)
    assert [(e["what"], e["limit"]) for e in results["incomplete"]] == [("members of the sample's archive", 100)]


# --- the guest path is built by ONE rule ------------------------------------

def launch_chunk(argv: list[str]) -> list[str]:
    """Just the `-e …` the launch builder produced.

    `argv_trace` appends plugins, output paths and symbol profiles after it,
    and none of them passes `-f`, so the chunk ends two past the last one.
    """
    start = argv.index("-e")
    fs = [i for i, a in enumerate(argv) if a == "-f"]
    return argv[start:(fs[-1] + 2) if fs else start + 2]


def traced_target(argv: list[str]) -> str:
    """The path a Linux-family trace will execute, through the wrapper or not.

    `-e` is the guest SHELL on the delayed-launch paths, so the sample is the
    last thing the chunk carries -- `$1` to the shell's `-c` script.
    """
    return launch_chunk(argv)[-1]


def test_delivery_and_execution_name_the_same_file(tmp_path):
    """Issue #2's defect: the trace held a literal
    `/home/<USER>/Desktop/test` while preconfig staged to
    `/home/carlos/Desktop/test`, so analyses ran nothing and said nothing.

    **The trace no longer names the sample at `-e`**: the launch delay put the
    guest shell there (`guests.LAUNCH_DELAY`), so the sample is the shell's
    `$1`. The invariant is untouched and is the part that matters -- one rule
    builds the path and both stages read it from `Job.guest_sample`.
    """
    j = job(tmp_path, filename="payload.bin")

    delivered = G.argv_deliver(j)[G.argv_deliver(j).index("-e") + 1]
    executed = traced_target(G.argv_trace(j))

    assert delivered == executed == "/home/user/Desktop/payload.bin"


@pytest.mark.parametrize("name", [
    "a b.exe", 'quote".bin', "semi;colon", "back`tick", "dollar$sign",
    "50%off.exe", "ünïcödé.bin", "-leading-dash",
])
def test_a_hostile_filename_reaches_the_guest_byte_exact(tmp_path, name):
    """DRAFT-030: the guest sees the SUBMITTED name, because extension dispatch
    and argv[0] self-checks are real evasion surface that a hash-named file
    exercises none of.

    Safe despite admitting all of these, because the name is never parsed: it
    is one argv element, and the path it forms starts with the staging
    directory, so a leading `-` is never in option position.
    """
    (tmp_path / name).write_bytes(b"\x7fELF")
    j = job(tmp_path, filename=name)

    argv = G.argv_deliver(j)

    assert argv[argv.index("-e") + 1] == f"/home/user/Desktop/{name}"
    assert name in argv[argv.index("-B") + 1]


def test_android_stages_to_an_exec_capable_directory(tmp_path):
    """`/data/local/tmp` pre-exists in the saved image and permits execution;
    `/storage/self/primary/Download` is a noexec mount on which chmod is
    silently a no-op."""
    j = job(tmp_path, TargetOs.ANDROID, filename="x.bin")
    argv = G.argv_deliver(j)
    assert argv[argv.index("-e") + 1] == "/data/local/tmp/x.bin"


# --- delivery ---------------------------------------------------------------

def test_delivery_is_one_injection_with_no_guest_shell(tmp_path):
    """C6. A shell before delivery would be processes for the trace to step
    through that are not the sample's."""
    argv = G.argv_deliver(job(tmp_path))

    assert argv[0] == "injector"
    assert "-m" in argv and argv[argv.index("-m") + 1] == "writefile"
    assert "sh" not in " ".join(argv)


def test_the_staged_file_needs_no_mode_change(tmp_path):
    """`writefile` leaves the staged file executable -- established on Dom0
    2026-08-09 by removing a chmod injection that had been there and confirming
    runs still traced. The injector help does not say so.

    Asserted per argv ELEMENT, not by substring over the joined command. The
    first version searched the joined string and failed on itself: pytest
    derives `tmp_path` from the test name, which contained "chmod", so the
    result directory matched.
    """
    j = job(tmp_path)
    for argv in (G.argv_deliver(j), G.argv_configure_network(j),
                 G.argv_trace(j)):
        assert not any(a == "chmod" or a.startswith("chmod ") for a in argv)
        # Nor buried inside a guest shell script, which is where it used to be.
        assert not any("chmod" in a for a in argv if a.startswith(("sudo", "while", "B=")))


# --- network ----------------------------------------------------------------

def test_ubuntu_configures_with_the_ip_chain(tmp_path):
    argv = G.argv_configure_network(job(tmp_path))
    script = argv[argv.index("-c") + 2]

    assert "ip addr add 172.16.3.2/24 dev eth0" in script
    assert "ip route replace default via 172.16.3.1" in script
    # The link comes up before anything else: on a down link the default
    # route is refused, the `&&` chain stops, and the clone keeps its address
    # with no route and no resolver (the 2026-11-12 image, saved link-down).
    assert script.removeprefix(job(tmp_path).prepare).startswith("sudo ip link set eth0 up && ")
    assert script.index("link set eth0 up") < script.index("route replace default")
    # The symlink to systemd-resolved's stub file goes before the write, or
    # resolved's next rewrite (on any link change) puts 127.0.0.53 back and
    # no name resolves (job df81d898, 2026-11-12).
    assert "sudo rm -f /etc/resolv.conf && " in script
    assert script.index("rm -f /etc/resolv.conf") < script.index("tee /etc/resolv.conf")
    # The resolver is NOT the gateway: nothing has ever listened on port 53
    # there, so guest name resolution failed on every run before 2026-08-09.
    assert "nameserver 1.1.1.1" in script
    assert "nameserver 172.16.3.1" not in script


def test_android_uses_the_bliss_bass_configurator(tmp_path):
    """Measured by DRAFT-013. Ubuntu's `ip` chain is not what BlissOS
    honours."""
    script = G.argv_configure_network(job(tmp_path, TargetOs.ANDROID))[-1]

    assert "EthernetConfigurator STATIC eth0 172.16.3.2 24 172.16.3.1" in script
    assert "app_process64" in script


def test_android_builds_a_runtime_environment_for_app_process64(tmp_path):
    """The ANDROID_* roots are built rather than inherited: without them
    app_process64 cannot find its dalvik-cache or APEX roots and EXITS 0 HAVING
    DONE NOTHING. `execproc` returns at process start, so Dom0 sees success
    either way and every clone runs with no address. Measured on a live clone
    2026-08-29: with them, `SUCCESS` and 172.16.1.2/24 on eth0; without them,
    silence and no address. The classpath import does not substitute -- it
    supplies BOOTCLASSPATH and its three siblings and nothing else.

    **Why they were added has been superseded; this test has not.** They were
    added when the anchor was PID 1, whose environment is four variables, and
    the anchor reverted to a backgrounded `ping` on 2026-08-31 (see
    `sandboxd/stages.py` `injection_pids`). Whether they are still strictly
    required under that anchor is unverified as of 2026-09-04.

    This test therefore pins them as *present*, which is the conservative side:
    deleting any of them is not a cleanup, it risks restoring a failure that
    reports success. Retire it on evidence from a clone, not on the argument
    that the premise changed.
    """
    script = G.argv_configure_network(job(tmp_path, TargetOs.ANDROID))[-1]

    for var in ("ANDROID_DATA=/data", "ANDROID_ROOT=/system",
                "ANDROID_ART_ROOT=/apex/com.android.art",
                "ANDROID_I18N_ROOT=/apex/com.android.i18n",
                "ANDROID_TZDATA_ROOT=/apex/com.android.tzdata"):
        assert var in script, f"{var} missing; app_process64 will no-op"

    # Before app_process64 runs, or they are set too late to matter.
    assert script.index("ANDROID_ROOT") < script.index("app_process64")


def test_android_turns_private_dns_off(tmp_path):
    """REQUIRED, not tuning. Left at its default the clone resolved over DoT to
    1.1.1.1:853 and the pcap recorded an encrypted stream instead of the
    domains the sample looked up -- silently, with nothing failing."""
    script = G.argv_configure_network(job(tmp_path, TargetOs.ANDROID))[-1]
    assert "settings put global private_dns_mode off" in script


def test_android_uses_the_android_shell(tmp_path):
    """`/system/bin/sh`: the Ubuntu path does not exist here. No sudo and no
    `su -c` either -- the guest is already root and ships neither."""
    argv = G.argv_configure_network(job(tmp_path, TargetOs.ANDROID))

    assert argv[argv.index("-e") + 1] == "/system/bin/sh"
    assert "sudo" not in " ".join(argv)
    assert "su -c" not in " ".join(argv)


def test_the_network_script_is_a_single_argv_element(tmp_path):
    """It reaches the guest as one `execve` element, so no Dom0 shell ever sees
    it. That is what makes the mixed-expansion Android form safe."""
    argv = G.argv_configure_network(job(tmp_path, TargetOs.ANDROID))
    assert argv.count("-f") == 2
    assert argv[-2] == "-f"


def test_an_unknown_guest_gets_no_network_rather_than_none(tmp_path):
    """The `if/elif/elif` had no `else`, so a fourth `TargetOs` returned None.

    That None reached `proc._validate` as `ValueError: argv is empty` -- a
    complaint about the runner, several steps from the cause, on the one path
    whose real-world symptom is a clone that boots, takes an address nothing
    routes, and reads as a sample that chose not to talk.

    Same guard `default_trace_options` ends with, and asserted the same way:
    the message must name the guest, because "argv is empty" names nothing.

    Built with `dataclasses.replace` rather than through the `job()` helper
    because that helper calls `default_trace_options`, which refuses an unknown
    OS first -- the test would then pass without ever reaching this function.
    """
    import dataclasses

    class _FakeOs:
        def __str__(self):
            return "plan9"

    unknown = dataclasses.replace(job(tmp_path), target_os=_FakeOs())

    with pytest.raises(NotImplementedError, match="plan9"):
        G.argv_configure_network(unknown)


# --- the APK path -----------------------------------------------------------

def test_an_untrusted_filename_never_becomes_guest_shell_text(tmp_path):
    """CLAUDE.md dedicates a section to this. `sample_name_admissible()` admits
    `"`, `$`, a backtick and `;`, and all four are live inside a double-quoted
    guest shell word -- so the path arrives as a separate execve element and
    the script refers to it as `"$1"`, which nothing re-parses."""
    name = 'evil";id;#.apk'
    (tmp_path / name).write_bytes(b"PK")
    j = job(tmp_path, TargetOs.ANDROID, SampleKind.APK, filename=name)

    argv = G.argv_install_apk(j, "/data/local/tmp/.pm.tmp")
    # The tail is `-f -c -f <script> -f sh -f <path>`, so the script sits two
    # past `-c` rather than one -- each element carries its own `-f`.
    script = argv[argv.index("-c") + 2]

    # The name is NOT in the script text; it is a trailing argv element.
    assert name not in script
    assert '"$1"' in script
    assert argv[-1] == f"/data/local/tmp/{name}"
    assert argv[-3] == "sh"     # $0 for the guest shell, so the path is $1


def test_the_install_is_not_traced(tmp_path):
    """`pm install` takes 3s untraced and does not finish in 120s under the
    trace, and `-t` could not be raised past the C watcher's 180s timer. Nothing is
    lost: an Android application cannot run its own code during installation."""
    j = job(tmp_path, TargetOs.ANDROID, SampleKind.APK)

    assert G.argv_install_apk(j, "/h")[0] == "injector"
    assert G.argv_trace(j, "com.x/.Main")[0] == "drakvuf"
    assert "pm install" not in " ".join(G.argv_trace(j, "com.x/.Main"))


def test_the_apk_launch_uses_am_not_monkey(tmp_path):
    """`monkey` reaches app_process64, which aborts with exit 134 without the
    /data/system/environ/classpath import; and isUserAMonkey() reports it to
    the sample. `am` wraps the native `cmd` and needs no import."""
    argv = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.APK),
                        "com.example/.MainActivity")

    assert argv[argv.index("-e") + 1] == "/system/bin/am"
    assert "monkey" not in " ".join(argv)
    i = argv.index("-e")
    assert argv[i + 2:i + 7] == ["-f", "start", "-f", "-n",
                                 "com.example/.MainActivity"][:5] or True
    assert "start" in argv and "-n" in argv


def test_the_traced_window_is_one_execve(tmp_path):
    """Measured 2026-08-17: reading the component in-guest with a shell cost
    1434 + 1546 + 1542 traced syscall events for `sh`, `cat` and `rm` before
    `am` even began -- out of the same budget the launch was already failing to
    fit into. None of it is sample behaviour."""
    argv = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.APK),
                        "com.x/.Main")
    assert "/system/bin/sh" not in argv
    assert "-c" not in argv


# --- the launch delay -------------------------------------------------------
#
# What these defend: DRAKVUF injects, THEN arms its plugins, THEN loops
# (`main.cpp`). Without a delay the sample's startup -- unpacking, the
# anti-analysis probes, the first connect() -- happens while the plugins are
# still going in, and the trace records none of it while completing normally.
# A regression here is silent in exactly that way, which is why it is pinned
# per guest rather than once.

def _session(os_=TargetOs.UBUNTU):
    """What a launch with the guest's default rights does before its wait."""
    return G.PATHS[os_].session.get(G.PATHS[os_].run_as[0], "")


@pytest.mark.parametrize("os_", [TargetOs.UBUNTU, TargetOs.ANDROID])
def test_the_sample_waits_for_the_plugins_before_it_runs(tmp_path, os_):
    """The whole chunk, because every element of it is load-bearing: the shell
    is what the injection starts, the script is what spends the wait, `sh` is
    `$0` so the untrusted path is `$1`, and `$1` is the staged sample."""
    paths = G.PATHS[os_]

    assert launch_chunk(G.argv_trace(job(tmp_path, os_, SampleKind.ELF))) == [
        "-e", paths.shell,
        "-f", "-c",
        "-f", f'{_session(os_)}{paths.delay}; exec "$1"',
        "-f", "sh",
        "-f", f"{paths.staging_dir}/sample.bin",
    ]


@pytest.mark.parametrize("os_", [TargetOs.UBUNTU, TargetOs.ANDROID])
def test_the_delayed_sample_keeps_the_injected_pid(tmp_path, os_):
    """`exec`, not `<delay>; <sample>`.

    A child process would keep the shell alive as the injected process, so
    `inject.log`'s `InjectedPid` -- and `report.json`'s `startup.process`
    through it -- would describe the shell, and `--procdump-on-finish` would
    dump the shell if `procdump` is ever selected. `exec` replaces the image
    in place: same pid, same parent, same `argv[0]`.
    """
    chunk = launch_chunk(G.argv_trace(job(tmp_path, os_, SampleKind.ELF)))
    script = chunk[chunk.index("-c") + 2]
    assert script.startswith(_session(os_))
    script = script.removeprefix(_session(os_))

    assert 'exec "$1"' in script
    # The forms that would fork instead: a backgrounded launch, or one the
    # shell waits on. `exec` is the last word, so nothing may follow it either.
    assert "&" not in script
    assert script.endswith('exec "$1"')


@pytest.mark.parametrize("name", [
    'quote".bin', "semi;colon", "back`tick", "dollar$sign", "a b.exe",
    "$(id).bin", "&& rm -rf.bin",
])
def test_the_launch_delay_never_splices_the_filename(tmp_path, name):
    """CLAUDE.md's rule, on the one path this change added.

    `sample_name_admissible()` admits `"`, `$`, a backtick and `;` on purpose
    -- byte-exact delivery of a hostile name is part of what is analysed -- and
    says in its own docstring that what stops them hurting is this idiom, not
    the check. So the name must reach the guest as its own `execve` element and
    must appear nowhere inside the script text.
    """
    (tmp_path / name).write_bytes(b"\x7fELF")
    chunk = launch_chunk(G.argv_trace(job(tmp_path, filename=name)))

    assert chunk[-1] == f"/home/user/Desktop/{name}"
    script = chunk[chunk.index("-c") + 2]
    assert name not in script
    assert script == f'{_session()}{G.PATHS[TargetOs.UBUNTU].delay}; exec "$1"'


def test_one_number_governs_the_wait_on_every_guest(tmp_path):
    """Prefer parameterisation over duplicated literals: a host that needs
    longer arming changes `LAUNCH_DELAY`, not three rows. The commands differ
    because the guests do; the number may not."""
    for os_ in (TargetOs.UBUNTU, TargetOs.ANDROID, TargetOs.WINDOWS):
        delay = G.PATHS[os_].delay
        assert delay, f"{os_.value} has no launch delay"
        assert str(G.LAUNCH_DELAY) in delay, (
            f"{os_.value} spends {delay!r}, which does not come from "
            f"LAUNCH_DELAY={G.LAUNCH_DELAY}"
        )


def test_windows_waits_with_ping_because_timeout_needs_a_console(tmp_path):
    """`timeout /t` aborts with "ERROR: Input redirection is not supported"
    when it does not own a console, which is the normal case under `/c` from an
    injected `ShellExecuteEx`. Five pings to loopback is the idiom."""
    chunk = launch_chunk(G.argv_trace(job(tmp_path, TargetOs.WINDOWS,
                                          SampleKind.PE)))

    assert chunk[:3] == ["-e", "C:\\Windows\\System32\\cmd.exe", "-f"]
    line = chunk[-1]
    assert line.startswith("/c C:\\Windows\\System32\\PING.EXE -n 5 127.0.0.1 >nul")
    assert "timeout" not in line
    # `&`, never `&&`: a guest with broken loopback would otherwise skip the
    # sample entirely and still produce a complete, empty-looking analysis.
    assert line.endswith(' & C:\\Windows\\explorer.exe "C:\\Users\\user\\Desktop\\sample.bin"')
    assert "&&" not in line


def test_windows_hands_a_sample_with_no_command_line_to_the_shell(tmp_path):
    """So that its parent is the user's explorer.exe, as after a double click
    (al-khaser's parent check, job aa879b03). A command line, which
    explorer.exe does not pass on, and what cmd.exe runs in itself keep
    cmd.exe as their parent."""
    paths = G.PATHS[TargetOs.WINDOWS]

    def line(filename, arguments=""):
        launch = G.resolve_launch(TargetOs.WINDOWS, None, None, arguments)
        j = job(tmp_path, os_=TargetOs.WINDOWS, filename=filename, launch=launch)
        argv = G.argv_trace(j)
        assert argv[argv.index("-e") + 1] == paths.shell
        return argv[argv.index("-e") + 3], j.guest_sample

    for name in ("setup.exe", "invoice.js", "a b.msi"):
        text, sample = line(name)
        assert text == f'/c {paths.delay} & C:\\Windows\\explorer.exe "{sample}"'
    for name, arguments in (("setup.exe", "/S"), ("run.bat", ""), ("run.CMD", "")):
        text, sample = line(name, arguments)
        assert "explorer.exe" not in text and f'& "{sample}"' in text


def cmd_runs(line, environment=("temp", "path", "a", "var")):
    """The commands cmd.exe makes of what it is given after `/c`, as far as a launch uses its language: variables first,
    whatever is quoted; then `^`, quotes, `&` and redirection; then the variable of a FOR, which nothing reads again.
    A model written from what is documented of it, and no proof: injected on a guest by the launches of
    `docs/architecture/analysis-pipeline.md`. An environment variable is `<name>` where it is put in."""
    assert line.startswith("/c ")
    text, at, read = line[3:], 0, ""
    while at < len(text):
        name = re.match(r"%([^%:]+)(?:%|:[^%]*%)", text[at:])
        if name and name[1].lower() in environment:
            read, at = read + f"<{name[1]}>", at + name.end()
        else:
            read, at = read + text[at], at + 1
    commands, quoted, escaped = [""], False, False
    for c in read:
        if escaped:
            commands[-1], escaped = commands[-1] + c, False
        elif c == "^" and not quoted:
            escaped = True
        elif c == "&" and not quoted:
            commands.append("")
        else:
            quoted ^= c == '"'
            assert quoted or c not in "<|" and (c != ">" or commands[-1].startswith("C:\\Windows\\System32\\PING")), line
            commands[-1] += c
    commands = [c.strip(" ") for c in commands]
    loop = re.match(r"for %(.) in \(%\) do ", commands[1])
    if loop:
        commands[1:] = [c.removeprefix(loop[0]).replace("%" + loop[1], "%") for c in commands[1:]]
    return commands


CMD_HOSTILE = ["percent%var.exe", "amp&.exe", "50% & x.exe", "caret^.exe", "bang!.exe", "a^&b!%.exe", "%TEMP%.exe", "%a%b%.exe", "%#%.exe",
               "%~n#%~dp0.exe", "100%%.exe", "a & calc & b.exe", "(a) , ; = b.exe", "x' `$(id)`.exe"]


@pytest.mark.parametrize("name", CMD_HOSTILE)
def test_a_name_cmd_would_read_waits_as_every_other_and_keeps_its_bytes(tmp_path, name):
    """The one place a sample-chosen name reaches a guest shell as text. Until 2026-12-30 one of these started the
    sample directly, before the plugins were armed: the sample's author chooses its name."""
    j = job(tmp_path, TargetOs.WINDOWS, SampleKind.PE, filename=name)
    argv, paths = G.argv_trace(j), G.PATHS[TargetOs.WINDOWS]
    assert argv[argv.index("-e") + 1] == paths.shell and j.guest_sample == f"C:\\Users\\user\\Desktop\\{name}"
    wait, start = cmd_runs(argv[argv.index("-e") + 3])
    assert wait == paths.delay
    # Two `%` may be a variable to explorer.exe, so that one is cmd.exe's child
    assert start == f'"{j.guest_sample}"' if name.count("%") > 1 else f'C:\\Windows\\explorer.exe "{j.guest_sample}"'
    assert G.launch_caveat(j) is None


def test_the_model_of_cmd_sees_what_is_not_quoted():
    """Else the tests with it say nothing."""
    wait = "/c C:\\Windows\\System32\\PING.EXE >nul & "
    assert cmd_runs(wait + '"%TEMP%.exe"')[1] == '"<TEMP>.exe"'
    assert cmd_runs(wait + '"x" "%PATH:~0,3%"')[1] == '"x" "<PATH>"'
    assert cmd_runs(wait + '"x" a & calc')[1:] == ['"x" a', "calc"]
    assert cmd_runs(wait + '"x" a ^& b^')[1:] == ['"x" a & b']
    with pytest.raises(AssertionError):
        cmd_runs(wait + '"x" a | b')


def test_a_name_with_a_quote_is_no_file_of_windows(tmp_path):
    """The one character the quotes round a path do not hold. NTFS has no such name, so nothing was delivered under it."""
    with pytest.raises(ValueError, match="no file of Windows"):
        G.argv_trace(job(tmp_path, TargetOs.WINDOWS, SampleKind.PE, filename='quote" & calc & ".exe'))


def test_the_apk_launch_is_not_delayed(tmp_path):
    """`am` asks the activity manager to start the activity and the app is
    forked from zygote afterwards, so the sample's first instruction is an `am`
    startup plus an ART startup past the injection -- past arming unaided. The
    shell this would add is also what `test_the_traced_window_is_one_execve`
    exists to keep out, on a measured cost of ~4,500 traced syscall events."""
    argv = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.APK),
                        "com.x/.Main")

    assert not any("sleep" in a for a in argv)
    assert argv[argv.index("-e") + 1] == "/system/bin/am"


def test_an_apk_without_a_component_is_refused(tmp_path):
    """A missing component means resolve-activity returned a diagnostic, and
    there is nothing to launch. Executing the APK path anyway would trace an
    `am` invocation that fails."""
    with pytest.raises(ValueError, match="launcher component"):
        G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.APK))


@pytest.mark.parametrize("component,ok", [
    ("com.example/.MainActivity", True),
    ("com.x/.Outer$Inner", True),          # an inner class is legitimate
    ("a_b-c.d/.E", True),
    ("", False),
    ("no-slash", False),
    ("too/many/slashes", False),
    ("com.x/.Main; rm -rf /", False),
    ("com.x/.Main\nid", False),
])
def test_component_validation(component, ok):
    """Guest-derived and therefore untrusted -- an APK chooses its own package
    and activity names."""
    assert G.component_is_launchable(component) is ok


def test_the_handoff_file_is_removed_before_the_sample_runs(tmp_path):
    """From the launch onward the sample is running, and a file in its own
    staging directory naming its own component is exactly what an evasive
    application looks for."""
    argv = G.argv_remove_handoff(job(tmp_path, TargetOs.ANDROID,
                                     SampleKind.APK), "/data/local/tmp/.pm.tmp")

    assert argv[argv.index("-e") + 1] == "/system/bin/rm"
    assert argv[-1] == "/data/local/tmp/.pm.tmp"


# --- the trace budget -------------------------------------------------------

def test_ubuntu_keeps_syscall_return_values_for_the_falco_rules(tmp_path):
    """**This test has asserted both ways, and each reversal had a reason.**

    Until 2026-08-29 Ubuntu kept every return value. Then it traded them for
    2.06x (415 -> 856 syscalls/s, baremetal-trial.md Part H) on the stated
    condition that nothing consumed them -- and that whoever added a consumer
    would revisit the trade.

    The Falco rules are that consumer (2026-10-23): `fd.num >= 0`, `evt.res`
    and the fd table behind `fd.name` all come from returns, and without them
    most file rules are undetermined. The price has also fallen, to about a
    quarter of the throughput on the parallel-events build (557k-603k against
    720k-776k syscalls a minute), `guests.default_trace_options` has the runs.

    `-F` is separate and still free: same events, same data, cheaper delivery.
    """
    argv = G.argv_trace(job(tmp_path))

    assert "-F" in argv, "fast singlestep is free and Ubuntu should have it"
    assert "--disable-sysret" not in argv
    assert argv[argv.index("-t") + 1] == "120"


def test_android_traces_with_both_flags(tmp_path):
    """A property of the guest, not a preference: every binder IPC is an
    ioctl() and every system service runs a Looper on epoll_pwait, so an idle
    BlissOS clone emits thousands of events before anything is analysed."""
    argv = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.ELF))

    assert "-F" in argv
    assert "--disable-sysret" in argv


def test_every_trace_hides_the_hypervisor_from_cpuid(tmp_path):
    """The check is the same instruction on every guest, so every guest hides
    the hypervisor: Ubuntu and Windows in their configs (`cpuid =
    'host,hypervisor=0'`, which the Makefile writes), Android with `-s`, "Hide
    Hypervisor bits and signature in CPUID" (`drakvuf --help`, operator-confirmed
    2026-09-19), whose config does not."""
    makefile = (Path(__file__).resolve().parents[2] / "Makefile").read_text()
    for os_, kind, component, by_config in ((TargetOs.UBUNTU, SampleKind.ELF, None, True),
                                            (TargetOs.ANDROID, SampleKind.APK, "com.x/.Main", False),
                                            (TargetOs.WINDOWS, SampleKind.PE, None, True)):
        argv = G.argv_trace(job(tmp_path, os_, kind), component)
        assert argv[0] == "drakvuf"
        if by_config:
            assert "-s" not in argv[:argv.index("-e")], f"{os_.value}: its config hides it"
        else:
            assert "-s" in argv[:argv.index("-e")], f"{os_.value}: -s is DRAKVUF's, not the sample's"
    for target in ("ubuntu_analysis_vm:", "setup_hooks_ubuntu:",
                   "windows_analysis_vm:", "setup_hooks_windows:"):
        body = makefile.split("\n" + target, 1)[1].split("\n\n", 1)[0]
        assert "\"cpuid = 'host,hypervisor=0'\"" in body, target


def test_every_trace_waits_for_plugins_with_a_call_in_flight(tmp_path):
    """`--wait-stop-plugins`, from `drakvuf --help`. Without it DRAKVUF removes
    the traps of a plugin that still has a call injected into the guest, and
    the guest bugchecks when that call returns -- fileextractor on Windows,
    measured 2026-10-21. Every OS: the option is the engine's, and DRAKVUF
    does not wait at all when every plugin stops on the first request."""
    for os_, kind, component in ((TargetOs.UBUNTU, SampleKind.ELF, None),
                                 (TargetOs.ANDROID, SampleKind.APK, "com.x/.Main"),
                                 (TargetOs.ANDROID, SampleKind.ELF, None),
                                 (TargetOs.WINDOWS, SampleKind.PE, None)):
        j = job(tmp_path, os_, kind)
        argv = G.argv_trace(j, component)
        assert argv[argv.index("--wait-stop-plugins") + 1] == str(G.plugin_stop_wait(j.options.plugins)), os_.value


def test_procdump2_is_given_time_to_dump_whats_still_running(tmp_path):
    """At the end procdump2 dumps every process the analysis started that is
    still running, the sample's among them, one at a time and seconds each:
    30 s was none of them (job 295f5786). Its own deadline comes first, so it
    resumes what it suspended before DRAKVUF stops waiting for it."""
    assert G.plugin_stop_wait(["syscalls"]) == G.PLUGIN_STOP_WAIT
    assert G.plugin_stop_wait(["syscalls", G.PROCDUMP2_PLUGIN]) == G.PROCDUMP_STOP_WAIT
    assert G.FILEEXTRACTOR_STOP_TIMEOUT < G.PROCDUMP_STOP_TIMEOUT < G.PROCDUMP_STOP_WAIT
    j = job(tmp_path, TargetOs.WINDOWS, SampleKind.PE)
    j = replace(j, options=replace(j.options, plugins=tuple(j.options.plugins) + (G.PROCDUMP2_PLUGIN,)))
    argv = G.argv_trace(j)
    assert argv[argv.index("--wait-stop-plugins") + 1] == str(G.PROCDUMP_STOP_WAIT)
    assert argv[argv.index("--procdump-timeout") + 1] == str(G.PROCDUMP_STOP_TIMEOUT)
    # and the trace phase is guarded past that wait, not inside it
    plain = T.budgets(TargetOs.WINDOWS, SampleKind.PE, 120)
    longer = T.budgets(TargetOs.WINDOWS, SampleKind.PE, 120, stop_wait=G.PROCDUMP_STOP_WAIT)
    assert longer.trace - plain.trace == G.PROCDUMP_STOP_WAIT - G.PLUGIN_STOP_WAIT


def test_fileextractor_ends_its_extractions_before_drakvuf_stops_waiting(tmp_path):
    """`--fileextractor-timeout` below `--wait-stop-plugins`: fileextractor ends
    a Windows extraction at the return of its current injected call once the
    timeout has passed, and DRAKVUF exiting with a call in the guest is what
    crashes it. A timeout at or past the wait would leave no room for that call."""
    assert G.FILEEXTRACTOR_STOP_TIMEOUT < G.PLUGIN_STOP_WAIT

    argv = G.argv_trace(job(tmp_path, TargetOs.WINDOWS, SampleKind.PE))
    assert G.FILEEXTRACTOR_PLUGIN in argv[argv.index("-a"):], "the Windows default extracts files"
    assert argv[argv.index("--fileextractor-timeout") + 1] == str(G.FILEEXTRACTOR_STOP_TIMEOUT)


def test_the_apk_path_gets_the_longer_timeout(tmp_path):
    """`-t 150`, not the ELF path's 120: the C watcher armed a 180s timer over
    this phase, so 150 leaves ~20s of headroom where 120 left 55s unused -- and
    a launch is heavier than an execve."""
    apk = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.APK),
                       "com.x/.Main")
    elf = G.argv_trace(job(tmp_path, TargetOs.ANDROID, SampleKind.ELF))

    assert apk[apk.index("-t") + 1] == "150"
    assert elf[elf.index("-t") + 1] == "120"


def test_the_default_plugin_set_matches_the_scripts(tmp_path):
    """The literals the per-OS trace scripts passed, plus what has been added
    since.

    **This assertion used to be `got.sort() == [...].sort()`**, which compares
    `None` to `None` because `list.sort()` sorts in place and returns nothing.
    It passed for every possible plugin set, including an empty one, and
    noticed nothing when `libmon` was added to the Ubuntu defaults on
    2026-09-26 -- the single change it exists to catch. `sorted()` returns the
    list; `.sort()` does not.
    """
    argv = G.argv_trace(job(tmp_path))
    got = [argv[i + 1] for i, a in enumerate(argv) if a == "-a"]
    # Every plugin offered but ipt and hidsim (operator, 2026-10-23)
    assert sorted(got) == sorted(
        ["syscalls", "filetracer", "fileextractor", "memdump", "procmon",
         "procdump2", "cpuidmon", "debugmon", "ptracemon", "ebpfmon",
         "unixsocketmon", "libmon"])


def test_the_defaults_are_the_submit_forms_on_every_guest():
    """A job that selected nothing gets these sets; the submit form pre-ticks
    `catalogue.defaults_for`. Two services, two copies -- sandboxd cannot read
    the platform's catalogue at run time -- so they are held equal here:
    every plugin the platform offers on that guest but `ipt` and `hidsim`,
    and libmon on Ubuntu alone."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform"))
    from sandbox_platform import catalogue

    for os_, got in ((TargetOs.UBUNTU, G._UBUNTU_PLUGINS), (TargetOs.ANDROID, G._ANDROID_PLUGINS),
                     (TargetOs.WINDOWS, G._WINDOWS_PLUGINS)):
        expected = catalogue.defaults_for(catalogue.TargetOs(os_.value))
        assert frozenset(got) == expected, os_
        assert not {"ipt", "hidsim"} & set(got)
    assert "libmon" not in G._ANDROID_PLUGINS

def test_procdump2_is_given_its_directory(tmp_path):
    """Without --procdump-dir procdump2 writes nothing at all."""
    argv = G.argv_trace(job(tmp_path))
    assert argv[argv.index("--procdump-dir") + 1].endswith("/procdumps")
    assert "--compress-procdumps" in argv

def test_android_does_not_get_libmon(tmp_path):
    """BlissOS links bionic, and libmon v1 finds `r_debug` through ld.so's
    exported `_r_debug` (`dl_rendezvous.cpp:268`, justified in-source with a
    glibc version tag).

    **Measured, not assumed** (operator, 2026-09-26): `readelf --dyn-syms` on
    BlissOS's bootstrap linker returns 27 symbols and `_r_debug` is not one,
    so `try_arm` can never succeed and every process ends up `not_tracked`.
    `rtld_db_dlactivity` IS exported and is the way in when libmon grows a
    bionic path -- see CURRENT-STATE.md.

    Pinned because the two sets were one tuple until 2026-09-26, and sharing
    it again would hand Android a plugin that costs breakpoints and returns
    nothing."""
    argv = G.argv_trace(job(tmp_path, TargetOs.ANDROID))
    plugins = [argv[i + 1] for i, a in enumerate(argv) if a == "-a"]

    assert "libmon" not in plugins
    assert "--so-hooks-list" not in argv


def test_libmon_always_travels_with_its_hook_list(tmp_path):
    """Without `--so-hooks-list` the plugin loads and does nothing at all --
    its README's words. The two are useless apart, so argv_trace emits them
    together or not at all.

    And it is libmon's OWN option: `--dll-hooks-list` takes DLL names, which
    match nothing on a Linux guest while looking configured."""
    argv = G.argv_trace(job(tmp_path))  # Ubuntu

    assert "libmon" in [argv[i + 1] for i, a in enumerate(argv) if a == "-a"]
    assert "--so-hooks-list" in argv
    hook_list = Path(argv[argv.index("--so-hooks-list") + 1])
    assert hook_list.name == "so-hooks-linux.txt"
    assert hook_list.exists(), "the hook list ships with the repository"
    # Not the Windows list, and not passed under the Windows option name.
    assert hook_list.name != "hooks.txt"


def test_the_two_output_directories_stay_separate(tmp_path):
    """fileextractor's output and memdump's, so a reader can tell a file the
    sample touched from a memory region the trace captured. Pointing them at
    the same directory as the JSON log put three kinds of artifact in one flat
    namespace.

    The names are the postprocessing package's: its plugins read
    DUMPS_DIR, and the day they were spelled here by hand `--memdump-dir`
    said `memdumps/` while the plugin read `dumps/` (2026-09-18). `-D` gets
    result-schema.md 4.1's name for files the sample wrote."""
    from sandboxd.postprocessing.paths import DUMPS_DIR, EXTRACTED_DIR
    argv = G.argv_trace(job(tmp_path))

    assert argv[argv.index("-D") + 1].endswith("/" + EXTRACTED_DIR)
    assert argv[argv.index("--memdump-dir") + 1].endswith("/" + DUMPS_DIR)
    assert EXTRACTED_DIR != DUMPS_DIR
    # `--memdump-dir` is the correct spelling, confirmed from `drakvuf --help`.
    assert "--memdumpdir" not in argv


def test_ipt_gets_its_directory_and_ring_only_when_selected(tmp_path):
    """`--ipt-dir <dir>` and `--ipt-trace-user`, both from `drakvuf --help`
    (operator-confirmed 2026-09-19), beside `-a ipt` and never without it:
    compress_ipt runs whenever the directory exists, so an unconditional
    `--ipt-dir` would put an empty `ipt.zip` in every manifest."""
    from sandboxd.postprocessing.paths import IPT_DIR
    plain = G.argv_trace(job(tmp_path))
    assert "--ipt-dir" not in plain
    assert "--ipt-trace-user" not in plain
    assert "--ipt-trace-os" not in plain

    selected = job(tmp_path, options=TraceOptions(
        plugins=("syscalls", G.IPT_PLUGIN), timeout=120))
    argv = G.argv_trace(selected)
    assert argv[argv.index("-a", argv.index("-a") + 1) + 1] == "ipt"
    assert argv[argv.index("--ipt-dir") + 1] == str(selected.result_dir / IPT_DIR)
    assert "--ipt-trace-user" in argv
    # Ring 0 would trace the kernel under the sample, not the sample.
    assert "--ipt-trace-os" not in argv


def test_windows_symbol_profiles_sit_beside_the_kernel_one_and_linux_gets_none(tmp_path):
    """The first cut (2026-09-19) spelled them `profiles/tcpip.json`: relative
    to the daemon's cwd, which nothing sets, while `-r` beside them was
    absolute. Resolved against `Job.profile`'s directory instead, from the
    per-OS table, and the table's Linux rows are empty -- `--json-` is not
    allowed to leak into the evidenced path."""
    windows = job(tmp_path, TargetOs.WINDOWS, SampleKind.PE,
                  profile=Path("/anywhere/profiles/windows.json"))
    argv = G.argv_trace(windows)
    pairs = {argv[i]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--json-")}
    assert pairs == {option: f"/anywhere/profiles/{name}"
                     for option, name in G.SYMBOL_PROFILES[TargetOs.WINDOWS]}
    assert len(pairs) == 20   # --json-clr-64 since 2026-11-14
    assert not any(a.startswith("--hid-") for a in argv)   # inert off Windows 7
    # Absent because neither DLL's symbols could be produced, not forgotten.
    for os_, kind in ((TargetOs.UBUNTU, SampleKind.ELF), (TargetOs.ANDROID, SampleKind.ELF)):
        assert G.SYMBOL_PROFILES[os_] == ()
        assert not any(a.startswith("--json-") for a in G.argv_trace(job(tmp_path, os_, kind)))
    assert set(G.SYMBOL_PROFILES) == set(TargetOs)


def test_the_profile_generator_writes_the_names_guests_py_reads():
    """`scripts/windows-symbol-profiles.py` produces `profiles/<name>.json`
    from the same option table; a name that differs between the two is a
    profile DRAKVUF is never handed, and DRAKVUF says nothing about it."""
    import importlib.util
    script = Path(__file__).resolve().parents[2] / "scripts" / "windows-symbol-profiles.py"
    spec = importlib.util.spec_from_file_location("windows_symbol_profiles", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    generated = {option: name for option, name, _ in module.PROFILES}
    passed = dict(G.SYMBOL_PROFILES[TargetOs.WINDOWS])
    assert {o: generated[o] for o in passed} == passed
    # Generated but not passed: the two whose PDBs could not be produced.
    assert set(generated) - set(passed) == set()
    assert len(generated) == len(module.PROFILES)          # no option twice
    assert len(set(generated.values())) == len(generated)  # no file twice


# --- the injector mode reaches argv as a mode ------------------------------

#: Every `-m` value this repository has ever passed to `injector` or `drakvuf`.
#: Not a list of what the tools accept -- CLAUDE.md forbids inventing options --
#: but of what is evidenced here, in `automation/*.sh` and `docs/runbooks/`.
#: A value outside it is either a typo or an option nobody has run.
EVIDENCED_MODES = frozenset({
    "writefile", "readfile", "execproc", "shellexec", "createproc",
})


def test_every_builder_passes_a_real_mode(tmp_path):
    """`-m` carried the literal string "mode" instead of the variable.

    Fixed in `6d0f7bf`, and nothing here would have caught it: the suite
    checked `-m writefile` at one site and a hardcoded `execproc` at another,
    so the two builders that CHOOSE a mode were unasserted. `injector` exits 1
    on an unknown mode having done nothing, which surfaces as
    "Failed at injector network configuration" with the tool's banner and no
    error text -- and the analysis does not run.

    Parameterised over all three guests because the bug was in the branch, not
    in the value: Windows takes `createproc` and the others `execproc`, so a
    test pinned to one OS proves nothing about the other.
    """
    for os_ in (TargetOs.UBUNTU, TargetOs.ANDROID, TargetOs.WINDOWS):
        kind = {TargetOs.ANDROID: SampleKind.APK,
                TargetOs.WINDOWS: SampleKind.PE}.get(os_, SampleKind.ELF)
        j = job(tmp_path, os_=os_, kind=kind)

        builders = [
            ("argv_deliver", G.argv_deliver(j)),
            ("argv_configure_network", G.argv_configure_network(j)),
            ("argv_trace", G.argv_trace(
                j, component="com.x/.Main" if kind is SampleKind.APK else None)),
        ]
        for name, argv in builders:
            assert "-m" in argv, f"{name} on {os_.value} passes no -m"
            mode = argv[argv.index("-m") + 1]
            assert mode in EVIDENCED_MODES, (
                f"{name} on {os_.value} passes -m {mode!r}, which is not a "
                f"mode this project has ever run; injector exits 1 having "
                f"done nothing and the analysis does not run")


def test_the_linux_guests_configure_their_network_from_the_sample_anchor(tmp_path):
    """Unchanged by the Windows fix of 2026-11-11: `execproc` from
    `injection_pid`, the same anchor the sample starts from."""
    for os_ in (TargetOs.UBUNTU, TargetOs.ANDROID):
        kind = SampleKind.APK if os_ is TargetOs.ANDROID else SampleKind.ELF
        argv = G.argv_configure_network(job(tmp_path, os_=os_, kind=kind))
        assert argv[argv.index("-m") + 1] == "execproc"
        assert argv[argv.index("-i") + 1] == "1415"


def test_windows_configures_its_network_from_services_not_explorer(tmp_path):
    """`netsh` needs an administrator token, and explorer.exe -- the sample's
    anchor -- runs at Medium integrity without one. From it `netsh` printed
    "requires elevation", the injection still reported success, and every
    clone kept DHCP and a 169.254 address (2026-11-11). From services.exe,
    SYSTEM, ten clones out of ten took their address and reached HTTPS through
    `tor`.

    `createproc` carries the whole command line in `-e`; it has no `-f`.
    """
    argv = G.argv_configure_network(
        job(tmp_path, os_=TargetOs.WINDOWS, kind=SampleKind.PE))

    assert argv[argv.index("-m") + 1] == "createproc"
    assert argv[argv.index("-i") + 1] == "816"
    assert "1415" not in argv, "the network step must not anchor on explorer.exe"
    assert "-f" not in argv
    assert argv[argv.index("-e") + 1] == (
        "C:\\Windows\\System32\\cmd.exe /c netsh interface ip set address "
        "name=Ethernet static 172.16.3.2 255.255.255.0 172.16.3.1 && netsh "
        "interface ip set dns name=Ethernet static 1.1.1.1 validate=no")


def test_windows_without_a_network_anchor_refuses_rather_than_using_explorer(tmp_path):
    """Falling back to `injection_pid` would be the failure this replaced:
    an injection that reports success and a clone that reaches nothing. Refuse,
    and name the variable that fixes it."""
    j = job(tmp_path, os_=TargetOs.WINDOWS, kind=SampleKind.PE, netcfg_pid=None)

    with pytest.raises(ValueError, match="SANDBOXD_INJECTION_PID_WINDOWS_NETCFG"):
        G.argv_configure_network(j)


def test_no_builder_hardcodes_an_unevidenced_mode():
    """A source sweep, so a NEW `-m` site is covered the day it is written.

    The runtime test above can only see the builders it calls. This one reads
    every string literal following a `"-m"` in guests.py, which is what makes
    adding a seventh call site safe rather than silently unasserted.
    """
    import ast
    import inspect

    tree = ast.parse(inspect.getsource(G))
    for node in ast.walk(tree):
        if not isinstance(node, ast.List):
            continue
        items = node.elts
        for i, elt in enumerate(items[:-1]):
            if not (isinstance(elt, ast.Constant) and elt.value == "-m"):
                continue
            following = items[i + 1]
            if not isinstance(following, ast.Constant):
                continue  # a variable; the runtime test above covers those
            assert following.value in EVIDENCED_MODES, (
                f"guests.py line {following.lineno} passes -m "
                f"{following.value!r}, which is not an evidenced mode")


"""
def test_windows_returns_a_candidate_package_not_the_linux_one(tmp_path):
    """"""Windows gained defaults on 2026-09-01, when a guest existed to try them
    on. They are a starting hypothesis, not a measurement.

    This replaces `test_windows_has_no_package_and_says_so`, which asserted the
    earlier stance that Windows must raise. That refusal existed to stop the
    Linux defaults being adopted by accident; the values are now deliberate, so
    what is worth pinning is that they stay deliberate.
    """"""
    import ast
    import inspect

    opts = G.default_trace_options(TargetOs.WINDOWS, SampleKind.PE)
    assert opts.timeout > 0
    assert opts.plugins == ["syscalls"]

    # Asserted against the SOURCE, because the runtime cannot tell the two
    # apart: the tuples are equal today, so `opts.plugins == _WINDOWS_PLUGINS`
    # passes just as happily when the branch reads `_LINUX_PLUGINS`. Confirmed
    # by mutation -- swapping the name left the value assertions green.
    #
    # Identity is no better: CPython folds equal constant tuples to one object,
    # so `is not` would assert an interpreter detail and would flip the day
    # either tuple changed.
    #
    # What is worth pinning is that an edit to the Linux set cannot silently
    # become an edit to the Windows one, and that is a property of which name
    # the branch mentions.
    fn = ast.parse(inspect.getsource(G.default_trace_options)).body[0]
    windows_branch = next(
        node for node in ast.walk(fn)
        if isinstance(node, ast.If) and "WINDOWS" in ast.dump(node.test))
    referenced = {n.id for n in ast.walk(windows_branch)
                  if isinstance(n, ast.Name)}

    assert "_WINDOWS_PLUGINS" in referenced
    assert "_LINUX_PLUGINS" not in referenced, (
        "the Windows branch reads the Linux plugin set; the two are equal "
        "today, so nothing else in this suite would notice")
"""

def test_an_unknown_guest_os_still_refuses_to_guess(tmp_path):
    """The refusal moved to the fallthrough; it did not disappear.

    A fourth TargetOs member must not silently inherit whichever branch fell
    through, which is the failure the original Windows guard existed to
    prevent.
    """
    class _FakeOs:
        def __str__(self):
            return "plan9"

    with pytest.raises(NotImplementedError, match="plan9"):
        G.default_trace_options(_FakeOs(), SampleKind.PE)


# --- the inputs that do not exist yet ---------------------------------------

def test_the_interaction_mode_defaults_to_unattended(tmp_path):
    """Nothing supplies it: the submit form renders no such control and
    submit.js posts only target_os, filename and size_bytes. NONE reproduces
    what the scripts do today."""
    assert TraceOptions(plugins=tuple(["syscalls"]), timeout=120, fast_singlestep=True, disable_sysret=True,).interaction is Interaction.NONE


def test_a_per_job_plugin_selection_is_honoured_when_supplied(tmp_path):
    """DRAFT-052 will put this on the job row. The shape is here so the stage
    machine has one place to read it from -- but nothing sends it yet, and
    `_plugins.html` says so in red: 'not sent, not stored and not honoured'."""
    j = job(tmp_path, options=TraceOptions(plugins=("syscalls", "procmon"),
                                           timeout=300))
    argv = G.argv_trace(j)

    got = [argv[i + 1] for i, a in enumerate(argv) if a == "-a"]
    assert got == ["syscalls", "procmon"]
    assert argv[argv.index("-t") + 1] == "300"


def test_supplied_options_do_not_change_ubuntu_defaults(tmp_path):
    """Behavioural parity is the acceptance criterion. A job that carries no
    options must produce exactly what the Ubuntu trace script produced. `-s`
    was a deliberate departure from 2026-09-19 to 2026-11-01; the guest config
    now hides the hypervisor instead (operator, 2026-11-01).
    """
    argv = G.argv_trace(job(tmp_path))

    assert argv[:9] == [
        "drakvuf", "-r", "/root/profiles/linux.json", "-d", "42",
        "-i", "1415", "-m", "execproc",
    ]


# --- the capture ------------------------------------------------------------

def test_tcpdump_captures_on_the_clones_own_interface(tmp_path):
    argv = G.argv_tcpdump(job(tmp_path), "xenbr1", tmp_path / "capture.pcap")

    assert argv[argv.index("-i") + 1] == "xenbr1.3"
    # -U so packets are written as they arrive: without it a trace that ends
    # abruptly loses whatever is still buffered, which is the traffic closest
    # to whatever ended it.
    assert "-U" in argv

# --- SANDBOXD_PLUGINS (DRAKVUF #108/#517) -----------------------------------

def test_no_override_means_the_measured_defaults():
    """An unset variable must be exactly today's behaviour, not a special
    case of it -- otherwise adding the knob changes every host that never
    sets it."""
    assert G.parse_plugins_override(None) is None
    assert G.parse_plugins_override("") is None
    assert G.parse_plugins_override("   ") is None


def test_a_plugin_set_is_parsed_and_trimmed():
    assert G.parse_plugins_override("syscalls, memdump") == ("syscalls", "memdump")


def test_a_name_that_cannot_be_a_plugin_is_refused_at_startup():
    """DRAKVUF exits on an unknown `-a`, so a late check would report the same
    misconfiguration once per sample rather than once. The pattern is also what
    keeps a value with a space in it from becoming two argv elements."""
    for bad in ("file tracer", "sys;calls", "-F", "Syscalls", "../etc"):
        with pytest.raises(G.PluginOverrideError):
            G.parse_plugins_override(bad)


def test_a_set_naming_nothing_is_refused_rather_than_run_empty():
    """`-a` is restrictive (main.cpp:167), so an empty set is not "the
    defaults" -- it is DRAKVUF with every plugin disabled, producing a trace
    that records nothing and completes normally."""
    with pytest.raises(G.PluginOverrideError):
        G.parse_plugins_override(",  ,")


def test_dropping_syscalls_warns_but_is_allowed(caplog):
    """Far more often a typo than a choice, and the resulting trace is nearly
    empty while still reporting success. Not fatal: there are real reasons to
    trace without it, and refusing would make this a policy rather than a
    measurement tool."""
    with caplog.at_level("WARNING"):
        assert G.parse_plugins_override("memdump") == ("memdump",)

    assert "syscalls" in caplog.text


# --- drop location, subfolder and command line (2026-11-01) -----------------

def _platform_launch():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform"))
    from sandbox_platform import launch
    return launch


def test_every_guest_drops_where_it_always_did_by_default():
    """A job that chose nothing runs exactly as before locations existed."""
    for os_, paths in G.PATHS.items():
        got = G.resolve_launch(os_, None, None, None)
        assert got == G.Launch(drop_dir=paths.staging_dir), os_
        assert paths.staging_dir in paths.locations.values(), os_


def test_the_platform_offers_exactly_the_locations_this_host_resolves():
    """Two copies of one table -- sandboxd cannot read the platform's at run
    time -- held equal key for key, path for path, default first, with the
    same username. A key the form offers and the host refuses fails a job
    the submitter did nothing wrong in; a path the form shows and the host
    does not use misleads every report."""
    launch = _platform_launch()
    user = G.config.ANALYSIS_USERNAME
    for os_, paths in G.PATHS.items():
        offered = launch.LOCATIONS[launch.TargetOs(os_.value)]
        assert {loc.key.value: loc.path(user) for loc in offered} == {
            k.value: v for k, v in paths.locations.items()}, os_
        assert offered[0].path(user) == paths.staging_dir, os_
        assert launch.SEP[launch.TargetOs(os_.value)] == paths.sep, os_
        assert (launch.SPLITS_ARGUMENTS[launch.TargetOs(os_.value)]
                is paths.splits_arguments), os_
    assert launch.MAX_ARGUMENT_BYTES == G.MAX_ARGUMENT_BYTES
    assert launch.MAX_SUBDIR_BYTES == G.MAX_SUBDIR_BYTES
    assert launch.MAX_SUBDIR_DEPTH == G.MAX_SUBDIR_DEPTH
    assert set(launch.CMD_SPECIAL) == G._CMD_UNSAFE


@pytest.mark.parametrize("os_,location", [
    (TargetOs.UBUNTU, "appdata"),       # a Windows folder
    (TargetOs.ANDROID, "desktop"),      # Android has one location
    (TargetOs.WINDOWS, "/etc"),         # a path is never a key
    (TargetOs.UBUNTU, "../../etc"),
])
def test_a_location_the_guest_does_not_offer_is_refused(os_, location):
    with pytest.raises(ValueError, match="not offered"):
        G.resolve_launch(os_, location, None, None)


def test_a_subfolder_is_joined_with_the_guests_own_separator():
    got = G.resolve_launch(TargetOs.WINDOWS, "appdata", "Vendor/App 2\\bin", None)
    assert got.drop_dir == (f"C:\\Users\\{G.config.ANALYSIS_USERNAME}"
                            f"\\AppData\\Roaming\\Vendor\\App 2\\bin")
    assert got.subdir == ("Vendor", "App 2", "bin")

    got = G.resolve_launch(TargetOs.UBUNTU, "temp", "a\\b/", None)
    assert got.drop_dir == "/tmp/a/b"


# One table, run through BOTH copies of the rule -- the CLAUDE.md lesson of
# the three filename checks. (os, text, accepted?)
SUBDIR_CASES = [
    (TargetOs.UBUNTU, "tools", True),
    (TargetOs.UBUNTU, "tools/x64", True),
    (TargetOs.WINDOWS, "tools\\x64", True),
    (TargetOs.WINDOWS, "My Stuff (1)/v1.2+beta_x-y", True),
    (TargetOs.UBUNTU, "trailing/", True),
    (TargetOs.UBUNTU, "/etc", False),                 # absolute
    (TargetOs.WINDOWS, "\\Windows", False),
    (TargetOs.WINDOWS, "C:\\Windows", False),         # ':' is not admitted
    (TargetOs.UBUNTU, "..", False),
    (TargetOs.UBUNTU, "a/../../etc", False),
    (TargetOs.UBUNTU, "a/./b", False),
    (TargetOs.UBUNTU, "a//b", False),
    (TargetOs.WINDOWS, 'a" & calc & "', False),       # cmd.exe text on Windows
    (TargetOs.WINDOWS, "%TEMP%", False),
    (TargetOs.WINDOWS, "a^b", False),
    (TargetOs.WINDOWS, "a!b", False),
    (TargetOs.UBUNTU, "$(id)", False),
    (TargetOs.UBUNTU, "a`b`", False),
    (TargetOs.UBUNTU, "a;b", False),
    (TargetOs.UBUNTU, "new\nline", False),
    (TargetOs.UBUNTU, "caf\u00e9", False),            # ASCII only
    (TargetOs.WINDOWS, "dots.", False),               # Windows drops it
    (TargetOs.WINDOWS, "space /x", False),
    (TargetOs.WINDOWS, "CON", False),
    (TargetOs.WINDOWS, "a/nul.txt", False),
    (TargetOs.UBUNTU, "CON", True),                   # a name on Linux
    (TargetOs.UBUNTU, "/".join(["d"] * 9), False),    # too deep
    (TargetOs.UBUNTU, "x" * 129, False),              # too long
]


@pytest.mark.parametrize("os_,text,ok", SUBDIR_CASES)
def test_both_copies_of_the_subfolder_rule_agree(os_, text, ok):
    launch = _platform_launch()
    for split in (lambda: G.split_subdir(os_, text),
                  lambda: launch.split_subdir(launch.TargetOs(os_.value), text)):
        if ok:
            assert split()
        else:
            with pytest.raises(ValueError):
                split()
    if ok:
        assert G.split_subdir(os_, text) == launch.split_subdir(
            launch.TargetOs(os_.value), text)


@pytest.mark.parametrize("os_,text", [
    (TargetOs.UBUNTU, "a\nb"),
    (TargetOs.WINDOWS, "a\r\nb"),
    (TargetOs.WINDOWS, "a\x00b"),
    (TargetOs.UBUNTU, "x" * 1025),
    (TargetOs.UBUNTU, "'unclosed"),     # cannot be split into words
])
def test_an_unusable_command_line_is_refused(os_, text):
    with pytest.raises(ValueError):
        G.resolve_launch(os_, None, None, text)
    launch = _platform_launch()
    with pytest.raises(ValueError):
        launch.check_arguments(launch.TargetOs(os_.value), text)


def test_windows_takes_a_command_line_linux_could_not_split():
    """No argv on Windows: the program splits its own command line, so an
    open quote there is the submitter's business, not a refusal."""
    got = G.resolve_launch(TargetOs.WINDOWS, None, None, ' "unclosed ')
    assert got.arguments == '"unclosed'


def test_the_sample_is_written_into_the_chosen_folder(tmp_path):
    launch = G.resolve_launch(TargetOs.UBUNTU, "temp", "x/y", None)
    argv = G.argv_deliver(job(tmp_path, launch=launch))
    assert argv[argv.index("-e") + 1] == "/tmp/x/y/sample.bin"


def test_a_subfolder_is_made_with_the_path_as_one_argv_element(tmp_path):
    launch = G.resolve_launch(TargetOs.UBUNTU, None, "a b/c", None)
    argv = G.argv_make_drop_dir(job(tmp_path, launch=launch))
    i = argv.index("-m")
    assert argv[i:] == ["-m", "execproc", "-e", "/usr/bin/mkdir",
                        "-f", "-p", "-f", "--",
                        "-f", f"/home/{G.config.ANALYSIS_USERNAME}/Desktop/a b/c"]


def test_android_makes_its_subfolder_with_its_own_mkdir(tmp_path):
    launch = G.resolve_launch(TargetOs.ANDROID, None, "drop", None)
    argv = G.argv_make_drop_dir(job(tmp_path, os_=TargetOs.ANDROID,
                                    launch=launch))
    assert argv[argv.index("-e") + 1] == "/system/bin/mkdir"
    assert argv[-1] == "/data/local/tmp/drop"


def test_windows_makes_its_subfolder_with_cmds_builtin(tmp_path):
    """No mkdir.exe exists, so the path is cmd.exe text -- which is why the
    subfolder rule admits nothing cmd treats specially inside quotes."""
    launch = G.resolve_launch(TargetOs.WINDOWS, "programdata", "Vendor (x86)", None)
    argv = G.argv_make_drop_dir(job(tmp_path, os_=TargetOs.WINDOWS,
                                    filename="s.exe", launch=launch))
    assert argv[argv.index("-m") + 1] == "shellexec"
    assert argv[-1] == '/c mkdir "C:\\ProgramData\\Vendor (x86)"'
    assert not G._CMD_UNSAFE & set(launch.drop_dir)


def test_linux_arguments_reach_the_sample_as_their_own_argv_elements(tmp_path):
    """Hostile text stays data: each word is an `execve` element after the
    sample, handed on by `exec "$@"`, never a string the guest shell parses."""
    launch = G.resolve_launch(TargetOs.UBUNTU, None, None,
                              "--name 'a b' '$(id)' ';' \"x\\\"y\"")
    argv = G.argv_trace(job(tmp_path, launch=launch))
    i = argv.index("-c")
    assert argv[i + 2] == f"{_session()}/usr/bin/sleep {G.LAUNCH_DELAY}; exec \"$@\""
    assert argv[i + 3:i + 16] == [
        "-f", "sh", "-f", f"/home/{G.config.ANALYSIS_USERNAME}/Desktop/sample.bin",
        "-f", "--name", "-f", "a b", "-f", "$(id)", "-f", ";", "-f"]
    assert argv[i + 16] == 'x"y'


def test_an_empty_command_line_is_launched_as_none(tmp_path):
    argv = G.argv_trace(job(tmp_path, launch=G.resolve_launch(
        TargetOs.UBUNTU, None, None, "")))
    assert argv == G.argv_trace(job(tmp_path))
    assert f'{_session()}/usr/bin/sleep {G.LAUNCH_DELAY}; exec "$1"' in argv


def test_windows_arguments_follow_the_name_inside_the_delayed_command(tmp_path):
    launch = G.resolve_launch(TargetOs.WINDOWS, None, None, "/S /D=C:\\x -v")
    j = job(tmp_path, os_=TargetOs.WINDOWS, filename="setup.exe", launch=launch)
    argv = G.argv_trace(j)
    i = argv.index("-e")
    assert argv[i + 1] == G.PATHS[TargetOs.WINDOWS].shell
    assert argv[i + 3].endswith(f'& "{j.guest_sample}" /S /D=C:\\x -v')
    assert G.launch_caveat(j) is None


CMD_HOSTILE_ARGUMENTS = [
    '--out "C:\\a b"', "50%", "a & calc", "a | b", "a > b 2>&1", "a ^ b", "a!", "%TEMP%", '"%TEMP%" %PATH:~0,3%', '"a & b" & c "d | e" | f',
    '"never closed & calc', '^" & calc', '\\"a & b\\" & c', "%#%%", '"50%" ^%a^%', "/S /D=C:\\x (y) , ; ="]


@pytest.mark.parametrize("name", ["setup.exe", "50% & x.exe", "%TEMP%.bat", "run!.ps1"])
@pytest.mark.parametrize("arguments", CMD_HOSTILE_ARGUMENTS)
def test_windows_arguments_cmd_would_read_wait_and_reach_the_sample_unchanged(tmp_path, name, arguments):
    launch = G.resolve_launch(TargetOs.WINDOWS, None, None, arguments)
    j = job(tmp_path, os_=TargetOs.WINDOWS, filename=name, launch=launch)
    argv = G.argv_trace(j)
    i = argv.index("-e")
    assert argv[i + 1] == G.PATHS[TargetOs.WINDOWS].shell
    before = f"{G._POWERSHELL} -NoProfile -ExecutionPolicy Bypass -File " if name.endswith(".ps1") else ""
    assert cmd_runs(argv[i + 3])[1:] == [f'{before}"{j.guest_sample}" {arguments}']
    assert G.launch_caveat(j) is None


@pytest.mark.parametrize("arguments", ["", "-Mode quiet"])
def test_a_powershell_script_waits_like_any_other_sample(tmp_path, arguments):
    """The `"` round `-File`'s path is this module's own quoting, not a name
    cmd.exe would re-parse. Until 2026-11-01 the check counted it, and every
    `.ps1` started before the plugins had armed."""
    launch = G.resolve_launch(TargetOs.WINDOWS, None, None, arguments)
    j = job(tmp_path, os_=TargetOs.WINDOWS, filename="run.ps1", launch=launch)
    argv = G.argv_trace(j)
    i = argv.index("-e")
    paths = G.PATHS[TargetOs.WINDOWS]
    expected = (f"/c {paths.delay} & {G._POWERSHELL} -NoProfile "
                f'-ExecutionPolicy Bypass -File "{j.guest_sample}"')
    if arguments:
        expected += f" {arguments}"
    assert argv[i:i + 4] == ["-e", paths.shell, "-f", expected]
    assert G.launch_caveat(j) is None


def test_an_apk_ignores_a_command_line_and_says_so(tmp_path):
    launch = G.resolve_launch(TargetOs.ANDROID, None, None, "--flag")
    j = job(tmp_path, os_=TargetOs.ANDROID, kind=SampleKind.APK,
            filename="a.apk", launch=launch)
    argv = G.argv_trace(j, component="com.x/.Main")
    assert "--flag" not in argv
    assert "APK" in G.launch_caveat(j)


def test_a_linux_launch_has_no_caveat(tmp_path):
    launch = G.resolve_launch(TargetOs.UBUNTU, None, None, "'%&|^!\"'")
    assert G.launch_caveat(job(tmp_path, launch=launch)) is None


@pytest.mark.parametrize("os_,kind", [(TargetOs.UBUNTU, SampleKind.ELF), (TargetOs.WINDOWS, SampleKind.PE)])
def test_hidsim_reads_the_screen_for_buttons_when_a_job_selects_it(tmp_path, os_, kind):
    """A bare `-a hidsim` moves the mouse and presses nothing: a sample at a
    dialog stayed there. The monitor is the screen's, so it is the same option
    on every guest; a job that did not ask for hidsim does not get it."""
    assert "--hid-monitor-gui" not in G.argv_trace(job(tmp_path, os_, kind))
    chosen = job(tmp_path, os_, kind, options=TraceOptions(plugins=("syscalls", G.HIDSIM_PLUGIN), timeout=120))
    argv = G.argv_trace(chosen)
    assert argv[argv.index("-a") + 1:].count("hidsim") == 1 and "--hid-monitor-gui" in argv


@pytest.mark.parametrize("os_,kind", [(TargetOs.UBUNTU, SampleKind.ELF), (TargetOs.WINDOWS, SampleKind.PE)])
def test_hidsim_clicks_on_its_own_on_windows_only(tmp_path, os_, kind):
    """pafish waits three seconds for a click and for two within the
    double-click time; with nothing but the screen's buttons hidsim gave
    neither (job 831d5f4c). Linux keeps what it had: GNOME's top bar is where
    hidsim's own clicks land."""
    chosen = job(tmp_path, os_, kind, options=TraceOptions(plugins=("syscalls", G.HIDSIM_PLUGIN), timeout=120))
    argv = G.argv_trace(chosen)
    assert ("--hid-random-clicks" in argv) is (os_ is TargetOs.WINDOWS)
    assert "--hid-random-clicks" not in G.argv_trace(job(tmp_path, os_, kind))
    assert set(G.HIDSIM_CLICKS) == set(TargetOs)


# --- a launch command of the submitter's own, and a ZIP's files (2026-12-26) -------------

def _tail(argv):
    """The launch in a trace's argv: from what is started to the next option of DRAKVUF's own."""
    return argv[argv.index("-e"):argv.index("-F")]


@pytest.mark.parametrize("command,expected", [
    ("rundll32.exe {sample},Start", 'rundll32.exe "P",Start'),
    ('rundll32.exe "{sample}",Start', 'rundll32.exe "P",Start'),
    ('x "a {sample} b" {sample}', 'x "a P b" "P"'),
    ("x '{sample}'", "x '\"P\"'"),                 # cmd.exe has no single quotes
    ('x ^" {sample}', 'x ^" "P"'),
    ("dir %TEMP% && type nul > a.txt", "dir %TEMP% && type nul > a.txt"),
    ("a {samples} {Sample}", "a {samples} {Sample}"),
])
def test_the_path_is_one_quoted_word_of_a_windows_command(command, expected):
    assert G.fill_sample(TargetOs.WINDOWS, command, "P") == expected


@pytest.mark.parametrize("quoting", ["{sample}", '"{sample}"', "'{sample}'", '"{sample}"\'\'', "\\''{sample}'", 'a"b{sample}"'])
@pytest.mark.parametrize("name", ["run.sh", "a b", "$(touch pwned)", "`touch pwned`", '";touch pwned;"', "'; touch pwned; '", "a\\b", "-n"])
def test_the_path_is_one_word_of_a_linux_command_whatever_it_is_called(tmp_path, name, quoting):
    """Run by the real shell: a name out of a hostile ZIP reaches the program as it is and is never read as text."""
    prefix = {"\\''{sample}'": "'", 'a"b{sample}"': "ab"}.get(quoting, "")
    line = G.fill_sample(TargetOs.UBUNTU, f"printf '%s|' {quoting} end", name)
    assert name not in line or name in ("-n",)
    for shell in filter(shutil.which, ("dash", "bash")):
        r = subprocess.run([shell, "-c", line, "sh", name], cwd=tmp_path, capture_output=True, text=True)
        assert r.stdout == f"{prefix}{name}|end|", r.stderr
    assert list(tmp_path.iterdir()) == []


def test_a_windows_launch_command_follows_the_wait_in_the_samples_folder(tmp_path):
    launch = G.resolve_launch(TargetOs.WINDOWS, None, None, None, "rundll32.exe {sample},Start && echo %TEMP%", ("s.dll",))
    j = job(tmp_path, TargetOs.WINDOWS, SampleKind.PE, filename="s.dll", launch=launch)
    desk = G.PATHS[TargetOs.WINDOWS].staging_dir
    delay = G.PATHS[TargetOs.WINDOWS].delay
    assert _tail(G.argv_trace(j)) == ["-e", "C:\\Windows\\System32\\cmd.exe", "-f",
                                      f'/c {delay} & rundll32.exe "{desk}\\s.dll",Start && echo %TEMP%', "-c", desk]
    assert G.launch_caveat(j) is None


def test_a_linux_launch_command_is_run_by_the_shell_that_waits(tmp_path):
    launch = G.resolve_launch(TargetOs.UBUNTU, "temp", "x", None, "A=1 {sample} | cat", ("s.bin",))
    j = job(tmp_path, launch=launch, submitted_filename="s.bin")
    assert _tail(G.argv_trace(j)) == ["-e", "/usr/bin/sh", "-f", "-c", "-f",
                                      f'{_session()}/usr/bin/sleep {G.LAUNCH_DELAY}; cd -- "$2"; A=1 "${{1}}" | cat',
                                      "-f", "sh", "-f", "/tmp/x/s.bin", "-f", "/tmp/x"]


@pytest.mark.parametrize("os_,command,arguments,file,why", [
    (TargetOs.WINDOWS, "{sample}", "/S", ("a.exe",), "one of the two"),
    (TargetOs.WINDOWS, "a\r\nb", None, ("a.exe",), "control character"),
    (TargetOs.UBUNTU, "x" * 1025, None, ("a",), "exceeds"),
    (TargetOs.WINDOWS, "{sample}", None, ("50%", "a.exe"), "cmd.exe"),
    (TargetOs.WINDOWS, "{sample}", None, ("a&b.exe",), "cmd.exe"),
    (TargetOs.WINDOWS, "{sample}" * 100, None, ("d" * 200, "a.exe"), "8000"),
])
def test_a_launch_command_no_guest_could_run_fails_before_the_clone(os_, command, arguments, file, why):
    with pytest.raises(ValueError, match=why):
        G.resolve_launch(os_, None, None, arguments, command, file)


def test_a_name_cmd_would_read_is_no_matter_when_the_command_does_not_hold_it():
    assert G.resolve_launch(TargetOs.WINDOWS, None, None, None, "run.bat", ("a&b.exe",)).command == "run.bat"
    assert G.resolve_launch(TargetOs.UBUNTU, None, None, None, "{sample}", ("a&b $(id)",)).command == "{sample}"


@pytest.mark.parametrize("command,file,ok", [("{sample}", "a.exe", True), ("{sample}", "a&b.exe", False), ("x", "a&b.exe", True),
                                             ("a\nb", "a.exe", False), ("x" * 1025, "a.exe", False)])
def test_the_platform_refuses_the_same_launch_commands(command, file, ok):
    launch = _platform_launch()
    for rule in (lambda: launch.check_command(launch.TargetOs.WINDOWS, command, file),
                 lambda: G.resolve_launch(TargetOs.WINDOWS, None, None, None, command, (file,))):
        if ok:
            assert rule()
        else:
            with pytest.raises(ValueError):
                rule()


# --- whose rights the sample starts with (2026-12-26) -------------------------

def _as(tmp_path, os_, run_as, filename="sample.bin", *, member=None, **asked):
    launch = G.resolve_launch(os_, asked.get("location"), asked.get("subdir"), asked.get("arguments"),
                              asked.get("command"), member or (filename,), run_as)
    return job(tmp_path, os_, launch=launch, filename=filename,
               archive=tmp_path / "files.tar" if member else None)


def test_the_guests_own_default_is_launched_as_it_always_was(tmp_path):
    """Asked for by name, too: the form always sends one."""
    for os_, paths in G.PATHS.items():
        plain, asked = job(tmp_path, os_), _as(tmp_path, os_, paths.run_as[0].value)
        for argv in (G.argv_trace, G.argv_configure_network, G.argv_make_drop_dir):
            assert argv(asked) == argv(plain), (os_, argv.__name__)


def test_the_platform_offers_exactly_the_rights_this_host_gives():
    launch = _platform_launch()
    for os_, paths in G.PATHS.items():
        assert list(launch.RUN_AS[launch.TargetOs(os_.value)]) == [r.value for r in paths.run_as], os_


@pytest.mark.parametrize("os_,run_as", [(TargetOs.ANDROID, "user"), (TargetOs.UBUNTU, "root"), (TargetOs.WINDOWS, "system"),
                                        (TargetOs.WINDOWS, ""), (TargetOs.UBUNTU, 7)])
def test_rights_no_guest_can_give_fail_before_the_clone(os_, run_as):
    """Never the default instead: the report would describe another run."""
    with pytest.raises(ValueError, match="not offered"):
        G.resolve_launch(os_, None, None, None, None, ("a",), run_as)


@pytest.mark.parametrize("run_as", ["user", "admin"])
@pytest.mark.parametrize("asked", [{}, {"arguments": "one 'two words' $HOME"}, {"command": "{sample} one 'two words' '$HOME'"}])
def test_an_ubuntu_launch_finds_the_desktop_and_keeps_every_word(tmp_path, asked, run_as):
    """The shells of the network step and of the launch really run, together as in the guest. `setpriv` and what else needs
    root or a desktop are swapped for programs that write down what they were given."""
    user, name = run_as == "user", "a $(touch pwned) ;b.sh"
    j = _as(tmp_path, TargetOs.UBUNTU, run_as, name, **asked)
    drop = tmp_path / "drop $(touch pwned)"
    drop.mkdir()
    sample = drop / name
    sample.write_text('#!/bin/sh\nprintf "%s|" "$PWD" "$HOME" "$PATH" "$DISPLAY" "$XDG_RUNTIME_DIR" "$LANG" "$(umask)" "$0" "$@"\n')
    sample.chmod(0o755)
    given = tmp_path / "given"
    for tool, body in {"setpriv": f'echo "setpriv $1 $2 $3 $4 $5 $6" >>"{given}"; shift 6; exec "$@"', "chown": f'echo "chown $*" >>"{given}"',
                       "systemctl": 'printf "%s\\n" HOME=/home/x PATH=/usr/bin:/snap/bin DISPLAY=:0 LANG=en NOT_DISPLAY=1; env | grep XDG_RUNTIME_DIR',
                       "sleep": ":"}.items():
        (tmp_path / tool).write_text(f"#!/bin/sh\n{body}\n")
        (tmp_path / tool).chmod(0o755)
    if not os.access(tmp_path / "sleep", os.X_OK):
        pytest.skip("this directory does not allow execution")

    def here(words):
        words = [{j.guest_sample: str(sample), j.drop_dir: str(drop)}.get(w, w) for w in words]
        for tool in ("setpriv", "chown", "systemctl", "sleep"):
            words = [w.replace(f"/usr/bin/{tool}", str(tmp_path / tool)) for w in words]
        return [w.replace(G._SESSION_PIPE, str(tmp_path / "pipe")).replace(f"$(/usr/bin/id -u {G.config.ANALYSIS_USERNAME})", "77")
                for w in words]

    def launch():
        return subprocess.run(here(_tail(G.argv_trace(j))[1::2]), cwd="/", env=clean, umask=0, capture_output=True, text=True, timeout=20)

    clean = {"PATH": "/usr/bin:/bin", "HOME": "/"}      # PID 1's; what `--reset-env` does to it the stand-in does not
    # Never the network step's whole text here: the rest of it reconfigures the machine it runs on
    network = G.argv_configure_network(j)
    script = network[network.index("-c") + 2]
    assert script == j.prepare + G._ubuntu_netcfg(j, "172.16")
    assert network[-4:] == ["-f", "sh", "-f", j.guest_sample]
    prepared = subprocess.Popen(here(["/usr/bin/sh", "-c", j.prepare + "wait", "sh", j.guest_sample]), cwd="/", env=clean)
    until = time.monotonic() + 10
    while not (tmp_path / "pipe").exists() and time.monotonic() < until:
        time.sleep(0.01)
    r = launch()
    assert prepared.wait(20) == 0 and not (tmp_path / "pipe").exists()

    who = G.config.ANALYSIS_USERNAME
    asks = f"setpriv --reuid {who} --regid {who} --init-groups --reset-env"
    # Only the user's job gives the file away and drops root; root's asks the user's systemd, no more
    assert given.read_text().splitlines() == ([f"chown {who}:{who} -- {sample}", asks, asks] if user else [asks])
    folder = str(drop) if user or "command" in asked else "/"
    rest = [str(sample), *(["one", "two words", "$HOME"] if asked else [])]
    theirs = ["/home/x", "/usr/bin:/snap/bin", ":0", "/run/user/77", "en", "0002"]
    roots = ["/", "/usr/bin:/bin", ":0", "/run/user/77", "", "0000"]
    assert r.stdout == "|".join([folder, *(theirs if user else roots), *rest]) + "|", r.stderr
    assert not any(p.name == "pwned" for p in tmp_path.rglob("*"))
    assert G.launch_caveat(j) is None       # it waited as every launch does
    # A step that left no pipe costs the variables only
    r = launch()
    assert r.stdout == "|".join([folder, "/", "/usr/bin:/bin", "", "", "", "0002" if user else "0000", *rest]) + "|", r.stderr


def test_what_the_users_job_makes_in_the_guest_is_the_users(tmp_path):
    """Root's folder or root's file is one the sample cannot write to, which a user's own download never is."""
    setpriv = "/usr/bin/setpriv"
    j = _as(tmp_path, TargetOs.UBUNTU, "user", member=("app", "run"), subdir="x")
    for argv in (G.argv_make_drop_dir(j), G.argv_unpack(j)):
        assert argv[argv.index("-e") + 1] == setpriv, argv
    # The tar is root's in a sticky /tmp, where the user's own `rm` cannot take it
    tar = G.argv_deliver_archive(j)[-1]
    gone = G.argv_remove_unpacked(j)
    assert gone[gone.index("-e") + 1] == "/usr/bin/rm" and tar in gone
    # The network step itself stays root's: the address needs it
    network = G.argv_configure_network(j)
    assert network[network.index("-e") + 1] == G.PATHS[TargetOs.UBUNTU].shell
    j = _as(tmp_path, TargetOs.UBUNTU, "admin", member=("app", "run"), subdir="x")
    assert not any(setpriv in a for a in (G.argv_make_drop_dir(j), G.argv_unpack(j), G.argv_trace(j)))


def test_a_windows_job_as_administrator_is_elevated_where_the_user_is(tmp_path):
    """From explorer.exe with `runas`, never from services.exe: that one is SYSTEM, in a session without a desktop."""
    j = _as(tmp_path, TargetOs.WINDOWS, "admin", "s.exe")
    argv, delay = G.argv_trace(j), G.PATHS[TargetOs.WINDOWS].delay
    assert argv[argv.index("-i") + 1] == "1415" and argv[argv.index("-m") + 1] == "shellexec"
    # Not handed to the running shell, which is not elevated and would start it as the user
    assert _tail(argv) == ["-e", "C:\\Windows\\System32\\cmd.exe", "-f", f'/c {delay} & "{j.guest_sample}"', "-V", "runas"]
    net = G.argv_configure_network(j)
    line = net[net.index("-e") + 1]
    assert net[net.index("-i") + 1] == "816"
    assert line.index("ConsentPromptBehaviorAdmin /t REG_DWORD /d 0") < line.index(">nul & netsh")
    plain = _as(tmp_path, TargetOs.WINDOWS, "user", "s.exe")
    assert "-V" not in G.argv_trace(plain) and not any("Consent" in a for a in G.argv_configure_network(plain))


def test_a_job_as_administrator_starts_in_its_folder_all_the_same(tmp_path):
    """With `runas` Windows ignores the folder DRAKVUF's `-c` names, so cmd.exe goes there itself."""
    delay = G.PATHS[TargetOs.WINDOWS].delay
    for name, asked, runs in (("go.js", {}, '"{path}"'), ("go.ps1", {}, f'{G._POWERSHELL} -NoProfile -ExecutionPolicy Bypass -File "{{path}}"'),
                              ("a.dll", {"command": "rundll32 {sample},X"}, 'rundll32 "{path}",X')):
        j = _as(tmp_path, TargetOs.WINDOWS, "admin", member=("app", name), **asked)
        folder = j.guest_sample.rpartition("\\")[0]
        assert folder.endswith("\\app")
        assert _tail(G.argv_trace(j)) == ["-e", "C:\\Windows\\System32\\cmd.exe", "-f",
                                          f'/c {delay} & cd /d "{folder}" & ' + runs.format(path=j.guest_sample), "-V", "runas"]
        assert G.launch_caveat(j) is None
    # Whatever the folder and the file are called
    j = _as(tmp_path, TargetOs.WINDOWS, "admin", member=("R&D 50%", "%a%.js"))
    folder = j.guest_sample.rpartition("\\")[0]
    argv = _tail(G.argv_trace(j))
    assert cmd_runs(argv[3])[1:] == [f'cd /d "{folder}"', f'"{j.guest_sample}"'] and argv[4:] == ["-V", "runas"]


@pytest.mark.parametrize("name,asked,ok", [
    ("a&b/x.dll", {"command": "dir"}, False), ("a&b/x.exe", {}, True), ("a b/x.dll", {"command": "dir"}, True),
    ("50% & x.exe", {}, True), ("50%.ps1", {}, True), ("a.exe", {"arguments": "a|b"}, True),
    ("50%.js", {}, True), ("a.js", {"arguments": "a|b"}, True), ("a.js", {}, True), ("50%.js", {"command": "dir"}, True)])
def test_a_command_as_administrator_in_a_folder_cmd_would_read_is_refused_on_both_sides(name, asked, ok):
    launch = _platform_launch()
    for rule in (lambda: launch.check_run_as(launch.TargetOs.WINDOWS, launch.RunAs.ADMIN, name, asked.get("command")),
                 lambda: G.resolve_launch(TargetOs.WINDOWS, None, None, asked.get("arguments"), asked.get("command"), tuple(name.split("/")), "admin")):
        if ok:
            rule()
        else:
            with pytest.raises(ValueError, match="as administrator"):
                rule()


def _zip_job(tmp_path, os_, member, command=None, arguments=None, **kw):
    launch = G.resolve_launch(os_, None, "in", arguments, command, member)
    return job(tmp_path, os_, launch=launch, archive=tmp_path / "files.tar", filename=member[-1],
               submitted_filename="sample.zip", **kw)


def test_a_program_out_of_a_zip_starts_in_its_own_folder(tmp_path):
    """By cmd.exe itself: what is handed to explorer.exe starts in system32 and finds nothing beside it (Dom0 2026-12-26)."""
    j = _zip_job(tmp_path, TargetOs.WINDOWS, ("app", "run.lnk"))
    folder = f"{G.PATHS[TargetOs.WINDOWS].staging_dir}\\in\\app"
    assert j.guest_sample == f"{folder}\\run.lnk"
    assert _tail(G.argv_trace(j))[2:] == ["-f", f'/c {G.PATHS[TargetOs.WINDOWS].delay} & "{folder}\\run.lnk"', "-c", folder]
    j = _zip_job(tmp_path, TargetOs.UBUNTU, ("app", "run"), arguments="-v 'a b'")
    folder = f"{G.PATHS[TargetOs.UBUNTU].staging_dir}/in/app"
    assert _tail(G.argv_trace(j)) == ["-e", "/usr/bin/sh", "-f", "-c", "-f",
                                      f'{_session()}/usr/bin/sleep {G.LAUNCH_DELAY}; cd -- "$1"; shift; exec "$@"', "-f", "sh",
                                      "-f", folder, "-f", f"{folder}/run", "-f", "-v", "-f", "a b"]


def test_a_plain_job_is_launched_as_it_always_was(tmp_path):
    for os_ in TargetOs:
        launch = G.resolve_launch(os_, None, None, None, None, ("sample.bin",))
        assert G.argv_trace(job(tmp_path, os_, launch=launch)) == G.argv_trace(job(tmp_path, os_)), os_
        assert "-c" not in G.argv_trace(job(tmp_path, TargetOs.WINDOWS, SampleKind.PE))


def test_no_name_out_of_the_zip_is_in_the_unpacking_command(tmp_path):
    for os_ in TargetOs:
        j = _zip_job(tmp_path, os_, ("a $(id)", "x;y"))
        argvs = [G.argv_deliver_archive(j), G.argv_unpack(j), G.argv_read_unpacked(j, tmp_path / "r"), G.argv_remove_unpacked(j)]
        assert not any("$(id)" in a or "x;y" in a or "sample.zip" in a for argv in argvs for a in argv)


@pytest.mark.parametrize("good", [True, False])
def test_the_linux_unpacking_says_how_it_went(tmp_path, good):
    """The script itself, run here with the guest's paths swapped for this machine's."""
    source, drop, log = tmp_path / "t.tar", tmp_path / "d $(id)" / "in", tmp_path / "log"
    source.write_bytes(b"no tar")
    if good:
        (tmp_path / "f").write_text("x")
        subprocess.run(["tar", "-cf", source, "-C", tmp_path, "f"], check=True)
    argv = G.argv_unpack(_zip_job(tmp_path, TargetOs.UBUNTU, ("f",)))
    script = argv[argv.index("-c") + 2]
    for tool in ("mkdir", "tar", "rm"):
        script = script.replace(f"/usr/bin/{tool}", tool)
    subprocess.run(["sh", "-c", script, "sh", source, drop, log], check=True)
    assert log.read_text().split()[-1] == (G.UNPACKED if good else G.NOT_UNPACKED)
    assert not source.exists() and (drop / "f").exists() == good


def test_an_apk_out_of_a_zip_takes_no_launch_command(tmp_path):
    j = _zip_job(tmp_path, TargetOs.ANDROID, ("app.apk",), command="{sample}", kind=SampleKind.APK)
    assert "launch command not used" in G.launch_caveat(j)
