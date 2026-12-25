"""An exec's variables, as the sample gave them (run-2 finding 13).

procmon joined them with commas and escaped nothing, and the signatures took the first `,NAME=` for the variable: a decoy
in HTTP_PROXY hid an LD_PRELOAD. DRAKVUF prints a list since 2026-12-24; what it printed before is still read, and every
value a name has in it is looked at.
"""
from __future__ import annotations

import pytest

from sandboxd.tests.linux_guest import Guest, fresh_loader  # noqa: F401
from sandboxd.tests.test_cape_signatures_linux import needs_tree
from sandboxd.tests.test_falco_paths import evaluate

pytestmark = needs_tree

PRELOADS, TUNABLES = "linux_ld_preload_environment", "linux_looney_tunables_exploit"
EVIL = "LD_PRELOAD=/tmp/.x/evil.so"
BAD_TUNABLES = "GLIBC_TUNABLES=glibc.malloc.mxfast=glibc.malloc.mxfast=AAAA"
ENGINES = pytest.mark.parametrize("said", (True, False), ids=("", "older-engine"))


def matched(envp, directory, said=True):
    results = Guest(env=envp, said=said).report(directory)
    assert results["statistics"]["signature_failures"] == []
    return {s["name"]: s["data"] for s in results["signatures"]}


@ENGINES
@pytest.mark.parametrize("envp, signature", (
    ([EVIL], PRELOADS),
    (["HTTP_PROXY=x,LD_PRELOAD=libc.so.6", EVIL], PRELOADS),
    (["HTTP_PROXY=x,LD_AUDIT=libc.so.6", "LD_AUDIT=/tmp/.x/audit.so"], PRELOADS),
    (["ALL_PROXY=x,LD_LIBRARY_PATH=/usr/lib", "LD_LIBRARY_PATH=/dev/shm/lib"], PRELOADS),
    (["LD_PRELOAD=libc.so.6,:/tmp/.x/evil.so"], PRELOADS),
    (["LD_PRELOAD=libc.so.6,x=:/tmp/.x/evil.so"], PRELOADS),
    ([BAD_TUNABLES], TUNABLES),
    (["ALL_PROXY=x,GLIBC_TUNABLES=glibc.malloc.mxfast=1", BAD_TUNABLES], TUNABLES)),
    ids=("plain", "decoy-HTTP_PROXY", "decoy-LD_AUDIT", "decoy-LD_LIBRARY_PATH", "comma", "unlisted-name", "tunables",
         "decoy-tunables"))
def test_a_decoy_hides_nothing(tmp_path, envp, signature, said):
    assert signature in matched(envp, tmp_path, said)


@ENGINES
@pytest.mark.parametrize("envp", (
    ["HTTP_PROXY=http://10.0.0.1:3128", "LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libfoo.so", "PWD=/home/user"],
    ["LD_PRELOAD=libmozsandbox.so"], ["GLIBC_TUNABLES=glibc.malloc.mxfast=1:glibc.malloc.tcache_count=1"],
    ["HTTP_PROXY=http://u:p,w@10.0.0.1:3128/?a=b", "PWD=/home/a,b"], ["PWD=/tmp/.x/y"], []),
    ids=("system-preload", "bare-name", "tunables", "commas", "PWD", "none"))
def test_an_ordinary_environment_matches_neither(tmp_path, envp, said):
    assert not {PRELOADS, TUNABLES} & set(matched(envp, tmp_path, said))


@pytest.mark.parametrize("envp, hit", (
    (["LD_PRELOAD=libc.so.6,PWD=:/tmp/.x/evil.so"], True),
    (["LD_PRELOAD=libc.so.6,OLDPWD=:/tmp/.x/evil.so", "PWD=/"], True),
    (["LD_PRELOAD=libc.so.6", EVIL], True), ([EVIL, "LD_PRELOAD=libc.so.6"], True),
    (["LD_PRELOAD=\1/tmp/.x/evil.so"], True),
    (["HTTP_PROXY=x,LD_PRELOAD=/tmp/.x/evil.so"], False)),
    ids=("listed-name-inside", "another-inside", "given-twice", "given-twice-last-harmless", "x01", "text-of-another-variable"))
def test_what_only_the_list_can_tell(tmp_path, envp, hit):
    data = matched(envp, tmp_path).get(PRELOADS)
    assert (data is not None) is hit
    if envp[0].startswith("LD_PRELOAD=libc.so.6,PWD"):
        assert data[0]["LD_PRELOAD"] == "libc.so.6,PWD=:/tmp/.x/evil.so"


@ENGINES
@pytest.mark.parametrize("envp", ([BAD_TUNABLES], [BAD_TUNABLES, "PWD=/home/user,GLIBC_TUNABLES="],
                                  ["GLIBC_TUNABLES=a", BAD_TUNABLES]), ids=("plain", "decoy-in-PWD", "given-twice"))
def test_falco_sees_every_value(tmp_path, envp, said):
    if not said and envp[0] == "GLIBC_TUNABLES=a":
        pytest.skip("the older engine printed the first of a name only")
    g = Guest(said=said)
    g.clone(101)
    g.execve("/usr/bin/su", ["su"], envp, on=101)
    assert evaluate(g, tmp_path, ("one", "evt.type = execve and proc.env[GLIBC_TUNABLES] contains mxfast"),
                    ("all", "evt.type = execve and proc.env contains mxfast"))[0] == ["all", "one"]


def test_reading_the_record():
    from sandboxd.postprocessing.drakvuf_records import environment, procmon_variables
    names = procmon_variables()
    assert {"LD_PRELOAD", "LD_AUDIT", "PWD", "GLIBC_TUNABLES"} <= set(names)
    assert environment(["A=1,B=2", "A=1,B=2", 7], names) == ["A=1,B=2", "A=1,B=2"]
    assert environment("HTTP_PROXY=a,b,x=1,LD_PRELOAD=/x,PWD=/", names) == ["HTTP_PROXY=a,b,x=1", "LD_PRELOAD=/x", "PWD=/"]
    assert environment("", names) == environment(None, names) == []
