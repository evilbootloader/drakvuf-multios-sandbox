"""A submitted ZIP or 7z: what of it reaches the guest, what does not, and what a hostile one can do (sandboxd/unpack.py).

The encrypted ZIPs are made by other programs -- `zip` for the old cipher, stream-zip for AES -- and every 7z by 7-Zip
itself (`sevenzip_archives.json`, with the options of each), so that the readers are not tested against their own idea
of the format.
"""
from __future__ import annotations

import base64
import io
import json
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import zipfile
import zlib
from datetime import datetime
from pathlib import Path

import pytest

from sandboxd import unpack as U
from sandboxd.guests import TargetOs
from sandboxd.naming import archive_path

ROOT = Path(__file__).resolve().parents[2]
MIB = 1 << 20
EXE, DLL = b"MZ" + b"e" * 5000, b"MZ" + b"d" * 70_000

# What is in each archive of sevenzip_archives.json. The program is made of calls and jumps, which is what 7-Zip's x86
# filters rewrite; some of its targets look like the first byte of another jump.
_CODE = b"MZ" + b"".join(b"\x55" * (i % 5) + op + struct.pack("<L", (0x1000 + 0x0F000000 * (i % 3) + 80 * (i % 7) - 9 * i) & 0xFFFFFFFF)
                         for i in range(120) for op in [(b"\xe8", b"\xe9", b"\x0f\x85", b"\x0f\x8f")[i * i % 4]]) + b"\xe8\x0f"
SEVENZIP_FILES = {"app/run.exe": _CODE, "app/lib ñ 测试.dll": bytes(range(256)) * 4, "app/empty.txt": b"", "read me.txt": b"read me\n" * 40}


def make(path: Path, files, **kw) -> Path:
    with zipfile.ZipFile(path, "w", **kw) as z:
        for name, data in files:
            z.writestr(name, data)
    return path


def run(tmp_path, archive, member, *, os_=TargetOs.WINDOWS, password="", max_bytes=64 * MIB, **kw):
    """(what `unpack` returns, the chosen file, {path: bytes} of the tar)."""
    sample, tar = tmp_path / "out.sample", tmp_path / "out.tar"
    done = U.unpack(archive, archive_path(member, windows=os_ is TargetOs.WINDOWS), os_, sample, tar, password,
                    max_bytes, **kw)
    with tarfile.open(tar) as t:
        members = t.getmembers()
        assert all(m.isreg() and m.mode == 0o755 and (m.uid, m.gid) == (0, 0) for m in members)
        return done, sample.read_bytes(), {m.name: t.extractfile(m).read() for m in members}


def with_zip_tool(tmp_path, password: str) -> Path:
    """A ZIP of the old cipher, made by Info-ZIP."""
    if shutil.which("zip") is None:
        pytest.skip("no `zip`; the old ZIP cipher is UNTESTED")
    src = tmp_path / "src" / "app"
    src.mkdir(parents=True)
    (src / "run.exe").write_bytes(EXE)
    (src / "lib.dll").write_bytes(DLL)
    out = tmp_path / "old.zip"
    subprocess.run(["zip", "-q", "-r", "-P", password, str(out), "app"], cwd=tmp_path / "src", check=True)
    return out


def with_aes(tmp_path, password: str, files=(("app/run.exe", EXE), ("app/lib.dll", DLL))) -> Path:
    stream_zip = pytest.importorskip("stream_zip", reason="stream-zip is not installed; AES ZIPs are UNTESTED")
    out = tmp_path / "aes.zip"
    out.write_bytes(b"".join(stream_zip.stream_zip(
        ((n, datetime(2026, 1, 2), 0o644, stream_zip.ZIP_32, (d,)) for n, d in files), password=password)))
    return out


# --- what the guest gets --------------------------------------------------------------------------

def test_the_chosen_file_and_all_the_others_beside_it(tmp_path):
    z = make(tmp_path / "a.zip", [("app/", b""), ("app/run.exe", EXE), ("app/data/lib.dll", DLL), ("readme.txt", b"")],
             compression=zipfile.ZIP_DEFLATED)
    done, sample, files = run(tmp_path, z, "app/run.exe")
    assert sample == EXE
    assert files == {"app/run.exe": EXE, "app/data/lib.dll": DLL, "readme.txt": b""}
    assert done == {"files": 3, "bytes": len(EXE) + len(DLL), "left_out_count": 0, "left_out": []}


@pytest.mark.parametrize("chosen,other", [("run.exe", "RUN.EXE"), ("app/run.exe", "APP/Run.exe"), ("invoice-2026.exe", "INVOIC~1.EXE")])
@pytest.mark.parametrize("first", [True, False])
def test_the_chosen_file_is_the_last_the_guest_unpacks(tmp_path, chosen, other, first):
    """To Windows the two names are one file, and its tar keeps the later one: the sample analysed here was `chosen`, and
    the one started there `other` (2026-12-26)."""
    files = [(chosen, EXE), (other, DLL)]
    _, sample, unpacked = run(tmp_path, make(tmp_path / "a.zip", files if first else files[::-1]), chosen)
    assert sample == EXE and list(unpacked.items()) == [(other, DLL), (chosen, EXE)]


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_the_other_compressions(tmp_path, method):
    big = bytes(range(256)) * 12_000            # over two of the reader's pieces
    _, sample, files = run(tmp_path, make(tmp_path / "a.zip", [("x", big), ("y", EXE)], compression=method), "x")
    assert sample == big and files["y"] == EXE


# UTF-8, as Info-ZIP on Linux has it. stream-zip takes a password that is not ASCII as Latin-1.
@pytest.mark.parametrize("pack,password", [(with_zip_tool, "infécted"), (with_aes, "infected")])
def test_a_password(tmp_path, pack, password):
    z = pack(tmp_path, password)
    _, sample, files = run(tmp_path, z, "app/run.exe", password=password)
    assert sample == EXE and files == {"app/run.exe": EXE, "app/lib.dll": DLL}
    with pytest.raises(U.Refused, match="no password was given"):
        run(tmp_path, z, "app/run.exe")
    for wrong in range(40):         # the old cipher checks one byte, so some of these get past the first check
        with pytest.raises(U.Refused, match="password"):
            run(tmp_path, z, "app/run.exe", password=f"wrong{wrong}")


def test_a_large_aes_file_with_incompressible_content(tmp_path):
    import random
    data = random.Random(1).randbytes(3 * MIB + 17)
    z = with_aes(tmp_path, "infected", [("big.bin", data)])
    assert run(tmp_path, z, "big.bin", password="infected")[1] == data


def test_a_changed_byte_is_noticed(tmp_path):
    files = [("app/run.exe", EXE), ("app/lib.dll", bytes(range(256)) * 300)]
    packed = [(make(tmp_path / f"{m}.zip", files, compression=m), "")
              for m in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)]
    for z, password in [(with_aes(tmp_path, "p"), "p"), *packed]:
        raw = bytearray(z.read_bytes())
        raw[len(raw) // 2] ^= 1
        z.write_bytes(raw)
        with pytest.raises(U.Refused, match="damaged"):
            run(tmp_path, z, "app/run.exe", password=password)


# --- what a hostile one can do --------------------------------------------------------------------

@pytest.mark.parametrize("name", ["../../etc/cron.d/x", "/etc/passwd", "a/../../x", "..\\..\\x", "a//b", "a/./b",
                                  "new\nline", "C:\\Windows\\x.exe", "a/nul.txt", "dots.", "x" * 256,
                                  "/".join("d" * 33)])
def test_a_name_that_is_no_plain_path_is_left_out_and_named(tmp_path, name):
    z = make(tmp_path / "a.zip", [("run.exe", EXE), (name, b"evil")])
    done, _, files = run(tmp_path, z, "run.exe")
    assert files == {"run.exe": EXE}
    assert done["left_out_count"] == 1 and done["left_out"][0][0] == name.replace("\\", "/")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a.zip", "out.sample", "out.tar"]


def test_a_link_is_left_out(tmp_path):
    link = zipfile.ZipInfo("logs")
    link.external_attr = 0o120777 << 16
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr(link, "/etc")
        z.writestr("run", EXE)
    done, _, files = run(tmp_path, tmp_path / "a.zip", "run", os_=TargetOs.UBUNTU)
    assert files == {"run": EXE} and done["left_out"] == [("logs", "a link")]
    with pytest.raises(U.Refused, match="cannot be started from the ZIP: a link"):
        run(tmp_path, tmp_path / "a.zip", "logs", os_=TargetOs.UBUNTU)


def test_what_unpacks_to_too_much_is_refused_before_a_byte_is_written(tmp_path):
    z = make(tmp_path / "a.zip", [("run.exe", EXE), ("zeros", bytes(3 * MIB))], compression=zipfile.ZIP_DEFLATED)
    with pytest.raises(U.Refused, match="unpacks to 3 MiB; this host takes 2"):
        run(tmp_path, z, "run.exe", max_bytes=2 * MIB)
    assert not (tmp_path / "out.tar").exists()


def test_a_size_that_lies_does_not_get_past_the_limit(tmp_path):
    """The directory says ten bytes, the content is a megabyte of zeros."""
    z = make(tmp_path / "a.zip", [("run.exe", bytes(MIB))], compression=zipfile.ZIP_DEFLATED)
    raw = bytearray(z.read_bytes())
    at = raw.rindex(b"PK\1\2")
    raw[at + 24:at + 28] = struct.pack("<L", 10)
    z.write_bytes(raw)
    with pytest.raises(U.Refused, match="damaged"):
        run(tmp_path, z, "run.exe")
    assert (tmp_path / "out.sample").stat().st_size <= 10


def test_too_many_files_and_a_file_that_is_there_twice(tmp_path):
    z = make(tmp_path / "a.zip", [(f"f{i}", b"") for i in range(12)])
    with pytest.raises(U.Refused, match="more than 11 entries"):
        run(tmp_path, z, "f0", max_files=11)
    with pytest.warns(UserWarning):
        twice = make(tmp_path / "b.zip", [("run.exe", EXE), ("run.exe", DLL)])
    with pytest.raises(U.Refused, match="2 times"):
        run(tmp_path, twice, "run.exe")
    with pytest.raises(U.Refused, match="is not in the ZIP"):
        run(tmp_path, z, "other")


@pytest.mark.parametrize("data", [b"", b"MZ not a zip", b"PK\5\6" + b"\xff" * 18, b"PK\1\2" + bytes(60)])
def test_what_is_no_zip_is_refused(tmp_path, data):
    (tmp_path / "a.zip").write_bytes(data)
    with pytest.raises(U.Refused):
        run(tmp_path, tmp_path / "a.zip", "x")


# --- a 7z -------------------------------------------------------------------------------------------

SEVENZIP = json.loads((ROOT / "sandboxd/tests/sevenzip_archives.json").read_text())["archives"]
NOT_READ = {"ppmd": "PPMd", "deflate64": "Deflate64"}
PASSWORD = "infécted"


def sevenzip(tmp_path, name: str) -> Path:
    out = tmp_path / "a.7z"
    out.write_bytes(base64.b64decode(SEVENZIP[name]["archive"]))
    return out


@pytest.mark.parametrize("name", [n for n in SEVENZIP if n not in NOT_READ and "link" not in n])
def test_a_7z_however_it_was_packed(tmp_path, name):
    z = sevenzip(tmp_path, name)
    password = PASSWORD if "-p" in SEVENZIP[name]["options"] else ""
    for member in SEVENZIP_FILES:
        done, sample, files = run(tmp_path, z, member, password=password)
        assert sample == SEVENZIP_FILES[member] and files == SEVENZIP_FILES
        assert (done["files"], done["left_out_count"]) == (len(SEVENZIP_FILES), 0)
    with tarfile.open(tmp_path / "out.tar") as t:
        assert {m.mtime for m in t.getmembers()} == {1767312000}


@pytest.mark.parametrize("name", [n for n in SEVENZIP if "-p" in SEVENZIP[n]["options"]])
def test_the_password_of_a_7z(tmp_path, name):
    z = sevenzip(tmp_path, name)
    with pytest.raises(U.Refused, match="encrypted and no password was given"):
        run(tmp_path, z, "app/run.exe")
    for wrong in ("infected", "x", PASSWORD + " "):
        with pytest.raises(U.Refused, match="^wrong password for"):
            run(tmp_path, z, "app/run.exe", password=wrong)


@pytest.mark.parametrize("name", NOT_READ)
def test_a_7z_this_host_cannot_read_says_what_it_is_packed_with(tmp_path, name):
    with pytest.raises(U.Refused, match=f"packed with {NOT_READ[name]}, which this host cannot read"):
        run(tmp_path, sevenzip(tmp_path, name), "app/run.exe")


def test_a_link_and_a_way_out_of_the_folder_in_a_7z_are_left_out(tmp_path):
    z = sevenzip(tmp_path, "a link and a way out")
    done, sample, files = run(tmp_path, z, "run", os_=TargetOs.UBUNTU)
    assert sample == b"\x7fELF run" and files == {"run": sample}
    assert [n for n, _ in done["left_out"]] == ["logs", "../../etc/cron.d/x"]
    with pytest.raises(U.Refused, match="cannot be started from the 7z: a link"):
        run(tmp_path, z, "logs", os_=TargetOs.UBUNTU)


@pytest.mark.parametrize("name", ["standard", "bcj2", "stored", "hidden names"])
def test_a_7z_with_a_byte_changed_is_refused_or_still_right(tmp_path, name):
    """Never other content than what was packed, wherever the byte is."""
    z = sevenzip(tmp_path, name)
    raw = z.read_bytes()
    refused = 0
    for at in range(0, len(raw), max(1, len(raw) // 300) if name != "hidden names" else 23):     # a key takes a while
        z.write_bytes(raw[:at] + bytes([raw[at] ^ 1 << at % 8]) + raw[at + 1:])
        try:
            assert run(tmp_path, z, "app/run.exe", password=PASSWORD)[2] == SEVENZIP_FILES, at
        except U.Refused:
            refused += 1
    assert refused > 30


def test_a_7z_cut_short_or_with_too_much_in_it(tmp_path):
    z = sevenzip(tmp_path, "standard")
    raw = z.read_bytes()
    with pytest.raises(U.Refused, match="more than 3 entries"):
        run(tmp_path, z, "app/run.exe", max_files=3)
    with pytest.raises(U.Refused, match="the 7z unpacks to 0 MiB; this host takes 0"):
        run(tmp_path, z, "app/run.exe", max_bytes=1000)
    for n in (0, 6, 31, 32, len(raw) // 2, len(raw) - 1):
        z.write_bytes(raw[:n])
        with pytest.raises(U.Refused):
            run(tmp_path, z, "app/run.exe")


# --- as the child it is ----------------------------------------------------------------------------

def child(tmp_path, archive, *more, password="", member="-app/run.exe"):
    return subprocess.run(
        [sys.executable, "-m", "sandboxd.unpack", str(archive), f"--member={member}", "--os", "windows",
         "--sample-out", str(tmp_path / "s"), "--tar-out", str(tmp_path / "t"), "--json", str(tmp_path / "j"),
         "--max-mib", "64", *more],
        cwd=ROOT, env={"PATH": "/usr/bin:/bin", U.PASSWORD_ENV: password}, capture_output=True, text=True, timeout=60)


def test_the_child_says_what_it_did_and_why_it_did_not(tmp_path):
    z = with_aes(tmp_path, "infected", [("-app/run.exe", EXE)])
    r = child(tmp_path, z, password="infected")
    assert r.returncode == 0, r.stderr
    assert json.loads((tmp_path / "j").read_text())["files"] == 1 and (tmp_path / "s").read_bytes() == EXE
    r = child(tmp_path, z, password="other")
    assert r.returncode == U.EXIT_REFUSED and r.stderr == f"{U.REFUSED}wrong password for '-app/run.exe'\n"


# --- names: one rule in three places ---------------------------------------------------------------

NAMES = [("app/run.exe", True, True), ("app\\run.exe", True, True), ("./run.exe", True, True), ("ñandú 测试 & 100%.exe", True, True),
         ("-x", True, True), ("a b/c d", True, True), ("a:b", False, True), ("what?", False, True), ("aux.txt", False, True),
         ("dot.", False, True), ("space ", False, True), ("CON/x", False, True), ("/abs", False, False), ("..", False, False),
         ("a/../b", False, False), ("a//b", False, False), ("a/", False, False), ("a\tb", False, False), ("a\x7f", False, False),
         ("\ud800", False, False), ("é" * 128, False, False), ("/".join(["d"] * 32), True, True), ("/".join(["d"] * 33), False, False),
         ("/".join(["d" * 200] * 3), False, False)]


@pytest.mark.parametrize("name,windows,linux", NAMES)
def test_both_copies_of_the_path_rule_agree(name, windows, linux):
    sys.path.insert(0, str(ROOT / "platform"))
    from sandbox_platform import launch
    for os_, ok in ((TargetOs.WINDOWS, windows), (TargetOs.UBUNTU, linux), (TargetOs.ANDROID, linux)):
        for rule in (lambda: archive_path(name, windows=os_ is TargetOs.WINDOWS),
                     lambda: launch.split_member(launch.TargetOs(os_.value), name)):
            if ok:
                assert "/".join(rule()) == name.replace("\\", "/").removeprefix("./")
            else:
                with pytest.raises(ValueError):
                    rule()


def odd_names(path: Path) -> Path:
    """Names in every encoding a ZIP can have them in, written as bytes."""
    def field(name: bytes, of: bytes) -> bytes:
        body = b"\1" + struct.pack("<L", zlib.crc32(of)) + name
        return struct.pack("<2H", 0x7075, len(body)) + body
    entries = [("ñ/测试.exe".encode(), 0x800, b""), (b"caf\x82\xe1.exe", 0, b""), (b"dir\\back.exe", 0, b""), (b"dir/", 0, b""),
               (b"____.exe", 0, struct.pack("<2H", 0x5455, 5) + b"\1" + bytes(4) + field("тест.exe".encode(), b"____.exe")),
               (b"stale.exe", 0, field("other.exe".encode(), b"renamed since")), ("\ufeffbom.exe".encode(), 0x800, b"")]
    body = directory = b""
    for raw, flags, extra in entries:
        head = struct.pack("<5H3L2H", 20, flags, 0, 0, 33, zlib.crc32(b"MZ"), 2, 2, len(raw), len(extra))
        directory += b"PK\1\2" + struct.pack("<H", 20) + head + struct.pack("<3H2L", 0, 0, 0, 0, len(body)) + raw + extra
        body += b"PK\3\4" + head + raw + extra + b"MZ"
    path.write_bytes(body + directory + b"PK\5\6" + struct.pack("<4H2LH", 0, 0, len(entries), len(entries), len(directory),
                                                                len(body), 7) + b"comment")
    return path


def in_node(tmp_path, script: str, call: str, cases: list) -> list:
    """What `call` of a page script answers for each case, a path and the rest of its arguments; an error's own fields."""
    if shutil.which("node") is None:
        pytest.skip("node is not installed; what the form lists is UNTESTED")
    program = ("var self = globalThis;\n" + (ROOT / "platform/sandbox_platform/ui/static" / script).read_text() + """
        const fs = require("fs");
        (async () => { for (const [p, ...rest] of JSON.parse(fs.readFileSync(process.argv[2]))) {
            let out; try { out = await CALL(new Blob([fs.readFileSync(p)]), ...rest); } catch (e) { out = [e.message, e.password]; }
            console.log(JSON.stringify(out)); } })();""".replace("CALL", call))
    (tmp_path / "list.js").write_text(program)
    (tmp_path / "cases.json").write_text(json.dumps([[str(p), *rest] for p, *rest in cases]))
    r = subprocess.run(["node", str(tmp_path / "list.js"), str(tmp_path / "cases.json")], capture_output=True, text=True, timeout=60)
    assert len(r.stdout.splitlines()) == len(cases), r.stderr
    return [json.loads(line) for line in r.stdout.splitlines()]


def test_the_form_lists_a_7z_as_the_host_does(tmp_path):
    cases, want = [], []
    for name, a in SEVENZIP.items():
        (tmp_path / name).write_bytes(base64.b64decode(a["archive"]))
        password = PASSWORD if "-p" in a["options"] else ""
        cases.append([tmp_path / name, password])
        want.append([{"name": e.name, "size": e.size, "encrypted": bool(password) and e.size > 0}
                     for e in U.opened(tmp_path / name, password).entries if not e.is_dir])
        if "link" not in name:
            assert sorted((f["name"], f["size"]) for f in want[-1]) == sorted((n, len(d)) for n, d in SEVENZIP_FILES.items())
    assert in_node(tmp_path, "sevenzip.js", "sandboxSevenZip.list", cases) == want

    hidden, open_ = tmp_path / "hidden names", tmp_path / "password"
    (tmp_path / "cut").write_bytes(hidden.read_bytes()[:-1])
    (tmp_path / "none").write_bytes(b"PK\3\4" * 20)
    got = in_node(tmp_path, "sevenzip.js", "sandboxSevenZip.list",
                  [[hidden, ""], [hidden, "infected"], [tmp_path / "cut", PASSWORD], [tmp_path / "none", ""], [open_, ""]])
    assert "is encrypted" in got[0][0] and got[0][1] == "needed"
    assert got[1] == ["Wrong password, or this 7z is damaged.", "wrong"]
    assert "cut short" in got[2][0] and "not a 7z" in got[3][0]
    assert len(got[4]) == len(SEVENZIP_FILES)           # only the content is encrypted


def zip_of(entries, before_end=b"", comment=b"") -> bytes:
    """A stored ZIP of (name, extra, comment, content), written as bytes; `before_end` stands before its end record."""
    body = directory = b""
    for raw, extra, note, data in entries:
        head = struct.pack("<5H3L2H", 20, 0, 0, 0, 33, zlib.crc32(data), len(data), len(data), len(raw), len(extra))
        directory += b"PK\1\2" + struct.pack("<H", 20) + head + struct.pack("<3H2L", len(note), 0, 0, 0, len(body)) + raw + extra + note
        body += b"PK\3\4" + head + raw + extra + data
    return body + directory + before_end + b"PK\5\6" + struct.pack("<4H2LH", 0, 0, len(entries), len(entries),
                                                                     len(directory) + len(before_end), len(body), len(comment)) + comment


def unicode_name(name: bytes, of: bytes) -> bytes:
    body = b"\1" + struct.pack("<L", zlib.crc32(of)) + name
    return struct.pack("<2H", 0x7075, len(body)) + body


def test_an_archive_with_two_lists_of_files_is_refused_here_and_in_the_form(tmp_path):
    """Its author has one list shown to the submitter and another used here: a harmless file ran under the chosen name."""
    decoy, malware = b"MZ decoy", b"MZ malware"
    both = tmp_path / "x.zip"
    both.write_bytes(sevenzip(tmp_path, "standard").read_bytes() + zip_of([(b"app/run.exe", b"", b"", malware)]))
    two = tmp_path / "two names.zip"
    two.write_bytes(zip_of([
        (b"a", unicode_name(b"run.exe", b"a") + unicode_name(b"x.dat", b"a"), b"", malware),
        (b"b", unicode_name(b"y.dat", b"b") + unicode_name(b"run.exe", b"b"), b"", decoy)]))
    # The list the form reads ends in a comment that holds another one, with the ZIP64 records that lead to it
    inner = b"PK\1\2" + struct.pack("<H", 20) + struct.pack("<5H3L2H", 20, 0, 0, 0, 33, zlib.crc32(decoy), 8, 8, 7, 0) \
        + struct.pack("<3H2L", 0, 0, 0, 0, 0) + b"run.exe"
    zip64 = b"PK\6\6" + struct.pack("<Q2H2L4Q", 44, 45, 45, 0, 0, 1, 1, len(inner), 0) + b"PK\6\7" + struct.pack("<LQL", 0, 0, 1)
    hidden = tmp_path / "zip64.zip"
    raw = zip_of([(b"run.exe", b"", inner + zip64, malware)])
    hidden.write_bytes(b"PK\3\4" + struct.pack("<5H3L2H", 20, 0, 0, 0, 33, zlib.crc32(decoy), 8, 8, 7, 0) + b"run.exe" + decoy + raw)

    for archive, member, says in ((both, "app/run.exe", "a 7z with a ZIP behind it"), (two, "run.exe", "two names"),
                                  (hidden, "run.exe", "two lists of its files")):
        with pytest.raises(U.Refused, match=says):
            run(tmp_path, archive, member)
    listed = in_node(tmp_path, "zip.js", "sandboxZip.list", [[both], [two], [hidden]])
    assert "This is a 7z" in listed[0][0] and "two names" in listed[1][0] and "ZIP64" in listed[2][0]
    # The form picks the reader by what this says, and not by the name
    ordinary = make(tmp_path / "a.zip", [("run.exe", EXE)])
    assert in_node(tmp_path, "sevenzip.js", "sandboxSevenZip.begins", [[both], [ordinary]]) == [True, False]


def test_ordinary_archives_that_look_a_little_like_two_are_read(tmp_path):
    zip64 = tmp_path / "zip64.zip"          # both records, as Python writes them past 65,535 files, with equal numbers
    raw = zip_of([(b"run.exe", b"", b"", EXE)])
    at = raw.rindex(b"PK\5\6")
    size, offset = struct.unpack_from("<2L", raw, at + 12)
    records = b"PK\6\6" + struct.pack("<Q2H2L4Q", 44, 45, 45, 0, 0, 1, 1, size, offset) + b"PK\6\7" + struct.pack("<LQL", 0, at, 1)
    for end in (raw[at:], raw[at:at + 12] + b"\xff" * 8 + raw[at + 20:]):
        zip64.write_bytes(raw[:at] + records + end)
        assert run(tmp_path, zip64, "run.exe")[1] == EXE
    # A ZIP stored in a 7z has its end record near the 7z's end, and not at it
    seven = sevenzip(tmp_path, "standard")
    seven.write_bytes(seven.read_bytes() + zip_of([(b"x", b"", b"", b"x")]) + bytes(40))
    assert run(tmp_path, seven, "app/run.exe")[1] == _CODE


def test_a_list_made_to_take_long_does_not_hold_the_form(tmp_path):
    """A pass over the whole name, or over all files, for every few bytes: the page stood still for minutes."""
    name = b"n" * 65_000
    wrong = struct.pack("<2H", 0x7075, 6) + b"\1" + bytes(4) + b"x"
    slow = tmp_path / "slow.zip"
    slow.write_bytes(zip_of([(name, wrong * 6_500, b"", b"")] * 30))
    header = b"\x01\x05" + b"\x93\x88" + b"\x0e\x82\x71" + bytes(625) + b"\x0f\x00" * 4_000_000 + b"\x00\x00"
    slow7z = tmp_path / "slow.7z"
    start = struct.pack("<QQL", 0, len(header), zlib.crc32(header))
    slow7z.write_bytes(b"7z\xbc\xaf\x27\x1c\0\4" + struct.pack("<L", zlib.crc32(start)) + start + header)
    before = time.monotonic()
    assert len(in_node(tmp_path, "zip.js", "sandboxZip.list", [[slow]])[0]) == 30
    assert "damaged" in in_node(tmp_path, "sevenzip.js", "sandboxSevenZip.list", [[slow7z]])[0][0]
    assert time.monotonic() - before < 20
    with pytest.raises(U.Refused, match="one property twice"):
        run(tmp_path, slow7z, "x")


def test_the_form_lists_the_names_the_host_looks_for(tmp_path):
    """A file is chosen by its name in the browser (ui/static/zip.js) and found by it here."""
    z = odd_names(tmp_path / "odd.zip")
    with zipfile.ZipFile(z) as zf:
        names = [n for n in map(U.member_name, zf.infolist()) if not n.endswith("/")]
    assert names == ["ñ/测试.exe", "caféß.exe", "dir/back.exe", "тест.exe", "stale.exe", "\ufeffbom.exe"]
    for name in names:
        assert run(tmp_path, z, name)[1] == b"MZ"
    old, aes = with_zip_tool(tmp_path, "x"), with_aes(tmp_path, "x")
    (tmp_path / "junk.zip").write_bytes(b"MZ" * 40_000)
    (tmp_path / "cut.zip").write_bytes(b"PK\5\6" + struct.pack("<4H2LH", 0, 0, 1, 1, 999, 0, 0))
    many = make(tmp_path / "many.zip", [(str(i), b"") for i in range(U.MAX_FILES + 1)])
    prefixed = tmp_path / "sfx.zip"
    prefixed.write_bytes(b"MZ stub" * 1000 + z.read_bytes())
    listed = in_node(tmp_path, "zip.js", "sandboxZip.list",
                     [[p] for p in (z, old, aes, tmp_path / "junk.zip", tmp_path / "cut.zip", many, prefixed)])
    assert [f["name"] for f in listed[0]] == names and not any(f["encrypted"] for f in listed[0])
    for got in listed[1:3]:
        assert sorted((f["name"], f["size"], f["encrypted"]) for f in got) == [("app/lib.dll", len(DLL), True), ("app/run.exe", len(EXE), True)]
    assert "not a ZIP" in listed[3][0] and "damaged" in listed[4][0] and "more than 5000 files" in listed[5][0]
    assert listed[6] == listed[0]
