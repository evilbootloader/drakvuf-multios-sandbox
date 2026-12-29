"""The files preconfig itself makes in a guest, and what the daemon reads of one that comes back.

A submitter chooses the names in an archive after the answer that names the job, and on Ubuntu the archive may be unpacked
into /tmp, where preconfig's own files are. Until 2026-12-29 those were `<first 8 characters of the job id>.log` and
`.tmp`, so a file of the archive could take the place of the one that says how the unpacking went, and the daemon read that
one whole and split it into words: a few hundred MiB of short words were Dom0's memory (X-543fb3c7f2).
"""
from __future__ import annotations

import io
import shutil
import subprocess
import sys
import threading
import tracemalloc
import zipfile
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import guests as G  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd import timing as T  # noqa: E402
from sandboxd.guests import SampleKind, TargetOs  # noqa: E402
from sandboxd.proc import Completed, CommandError  # noqa: E402
from sandboxd.tests import test_stages as stages  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402
from sandboxd.tests.test_guests import job  # noqa: E402

MIB = 1 << 20
BEAT = SimpleNamespace(cancelled=threading.Event())


def done(argv, rc=0) -> Completed:
    return Completed(argv=tuple(argv), returncode=rc, stdout="", stderr="", duration=0.0)


# --- the names -----------------------------------------------------------------------------

def own_files(j) -> set:
    """What the guest is told to call preconfig's files, over all the commands that use them."""
    return {word.strip('"') for argv in (G.argv_deliver_archive(j), G.argv_read_unpacked(j, Path("/x"))) for word in argv[-1:]}


@pytest.mark.parametrize("os_", list(TargetOs))
def test_no_file_of_an_archive_can_be_given_a_name_of_preconfigs(tmp_path, os_):
    launch = G.resolve_launch(os_, None, "in", None, None, ("run",))
    one, other = (job(tmp_path, os_, launch=launch, archive=tmp_path / "files.tar") for _ in range(2))
    assert one.job_id == other.job_id
    assert not own_files(one) & own_files(other), "the same job gives the same names: they can be known before the archive is made"
    assert not any(one.job_id[:8] in name for name in own_files(one))
    # One run's commands agree, whatever is added to the job in between
    later = replace(one, hooks_list=tmp_path / "hooks.txt")
    assert own_files(later) == own_files(one) and len(own_files(one)) == 2
    unpack, remove = " ".join(G.argv_unpack(later)), " ".join(G.argv_remove_unpacked(later))
    tar, log = sorted(own_files(one), key=lambda name: name.endswith(".log"))
    assert tar in unpack and log in unpack and log in remove


def test_nor_the_name_of_an_apks_launcher_component(tmp_path):
    """A `.pm.tmp` in the archive was a component to start before the installer had written its own."""
    names = []
    for run in ("one", "two"):
        (tmp_path / run / "results").mkdir(parents=True)
        a, sample = analysis(tmp_path / run, b"org.example/.Main\n")
        a._preconfig(job(tmp_path / run, TargetOs.ANDROID, SampleKind.APK, sample_path=sample), BEAT)
        [read] = [x for x in a._runner.argvs() if "readfile" in x]
        [install] = [x for x in a._runner.argvs() if any("pm install" in word for word in x)]
        [remove] = [x for x in a._runner.argvs() if "/system/bin/rm" in x]
        assert any(f"> {read[-1]}" in word for word in install) and remove[-1] == read[-1]
        names.append(read[-1])
    assert names[0] != names[1]


class Guest:
    """An Ubuntu guest whose file system is a directory: the injections of preconfig, done for real."""

    def __init__(self, root: Path):
        self.root = root
        (root / "tmp").mkdir(parents=True)
        self.read_back = []

    def path(self, name: str) -> Path:
        return self.root / name.lstrip("/")

    def __call__(self, argv) -> Completed:
        given = {flag: argv[i + 1] for i, flag in enumerate(argv) if flag in ("-m", "-B", "-e")}
        if given["-m"] == "writefile":
            shutil.copyfile(given["-B"], self.path(given["-e"]))
        elif given["-m"] == "readfile":
            if not self.path(given["-e"]).is_file():
                return done(argv, 1)
            shutil.copyfile(self.path(given["-e"]), given["-B"])
            self.read_back.append(Path(given["-B"]).read_bytes())
        else:
            words = [w for flag, w in zip(argv, argv[1:]) if flag == "-f"]
            if given["-e"].endswith("/rm"):
                subprocess.run(["rm", *(str(self.path(w)) if w.startswith("/") else w for w in words)], check=True)
            elif "tar" in " ".join(words):
                script = words[1].replace("/usr/bin/", "")
                subprocess.run(["sh", "-c", script, *(str(self.path(w)) if w.startswith("/") else w for w in words[2:])], check=True)
        return done(argv)


def test_an_archive_that_guesses_the_name_does_not_speak_for_the_unpacking(tmp_path):
    """The archive of the finding, unpacked into /tmp by the script the guest gets."""
    stolen = b"no OK here " * 1000
    lease = stages.FakeLease()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in {"run.bin": stages._ELF, f"{lease.job_id[:8]}.log": stolen, f"{lease.job_id[:8]}.tmp": stolen}.items():
            z.writestr(name, data)
    guest, runner, cfg = Guest(tmp_path / "guest"), stages.runner_ready(), stages.config(tmp_path)

    def unpack(argv):
        r = subprocess.run(argv, capture_output=True, text=True, cwd=stages.ROOT, env=runner.env)
        return Completed(argv=argv, returncode=r.returncode, stdout=r.stdout, stderr=r.stderr, duration=0.0)

    runner.hook((sys.executable, "-m", "sandboxd.unpack"), unpack)
    runner.hook(("injector",), guest)
    cfg.config_dir.mkdir(parents=True)
    cfg.waits = T.Waits(settle=0.0, unpacked_poll=0.0, unpacked_timeout=1.0)
    lease = replace(lease, submitted_filename="s.zip", sha256=stages.digest(buf.getvalue()), archive_member=("run.bin",),
                    drop_location="temp")
    outcome = S.Analysis(stages.FakeApi(sample_bytes=buf.getvalue()), runner, cfg).run(lease, 3)
    assert outcome.state == "completed", outcome.failure_reason
    assert guest.read_back == [b"OK\n"], "the daemon read a file of the archive"
    # Its files are where they belong, and nothing of preconfig's is left beside them
    assert sorted(p.name for p in (tmp_path / "guest" / "tmp").iterdir()) == [
        f"{lease.job_id[:8]}.log", f"{lease.job_id[:8]}.tmp", "run.bin"]


# --- how much of one is read ---------------------------------------------------------------

def peak(call) -> int:
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def analysis(tmp_path, content: bytes) -> tuple:
    """An Analysis whose guest answers every `readfile` with `content`, and a job of it."""
    source = tmp_path / "in-the-guest"
    source.write_bytes(content)
    runner = FakeRunner()

    def injector(argv):
        if "readfile" in argv:
            shutil.copyfile(source, argv[argv.index("-B") + 1])
        return done(argv)

    runner.hook(("injector",), injector)
    cfg = stages.config(tmp_path)
    cfg.waits = T.Waits(settle=0.0, apk_component_timeout=0.0, apk_component_poll=0.0, unpacked_poll=0.0, unpacked_timeout=0.0)
    (tmp_path / "work" / "sample").mkdir(parents=True)
    return S.Analysis(stages.FakeApi(), runner, cfg), tmp_path / "work" / "sample" / "s.bin"


def test_the_end_of_the_unpacking_is_read_and_not_all_that_is_before_it(tmp_path):
    a, sample = analysis(tmp_path, b"a " * (2 * MIB) + b"\nOK\n")
    j = job(tmp_path, sample_path=sample, archive=tmp_path / "files.tar")
    assert peak(lambda: a._deliver_archive(j, tmp_path / "log", lambda what: 5.0, BEAT)) < 8 * MIB


def test_what_tar_said_last_is_in_the_failure(tmp_path):
    a, sample = analysis(tmp_path, b"a " * (2 * MIB) + b"tar: No space left on device\nFAILED\n")
    j = job(tmp_path, sample_path=sample, archive=tmp_path / "files.tar")
    with pytest.raises(CommandError, match="No space left on device"):
        a._deliver_archive(j, tmp_path / "log", lambda what: 5.0, BEAT)


def test_a_launcher_component_is_not_read_beyond_what_one_can_be(tmp_path):
    a, sample = analysis(tmp_path, b"abc " * (4 * MIB))
    j = job(tmp_path, TargetOs.ANDROID, SampleKind.APK, sample_path=sample)

    def wait():
        with pytest.raises(CommandError, match="no usable launcher component"):
            a._await_component(j, "/data/local/tmp/x", tmp_path / "component", lambda what: 5.0, BEAT)

    assert peak(wait) < 8 * MIB
