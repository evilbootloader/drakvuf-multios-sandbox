"""A VLAN whose teardown did not finish: tried again at once, and later, and used again only when nothing is left on it.

One try, right after `xl destroy`, met a volume that was still open ("Logical volume in use"), and the VLAN was then lost
until somebody restarted the daemon. Two of those stopped a host with two VLANs for everybody.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sandboxd import sweep  # noqa: E402
from sandboxd.proc import Completed  # noqa: E402
from sandboxd.tests import test_daemon as TD  # noqa: E402
from sandboxd.tests import test_stages as TS  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402

CLONE = "ubuntu_sandbox-1-clone"


class Host(FakeRunner):
    """Domains and volumes that are there until something removes them, and `stuck`, what does not go."""

    def __init__(self, stuck=()):
        super().__init__()
        self.domains, self.volumes, self.stuck, self.silent = set(), {"ubuntu_sandbox"}, set(stuck), set()
        for prefix, does in ((("xl", "restore"), self._restore), (("xl", "destroy"), self._destroy), (("xl", "list"), self._list),
                             (("xl", "domid"), self._domid), (("lvs",), self._lvs), (("lvcreate",), self._lvcreate),
                             (("lvremove",), self._lvremove), (("lvdisplay",), self._lvdisplay)):
            self.hook(prefix, does)

    @staticmethod
    def _said(argv, rc=0, stdout=""):
        return Completed(argv=argv, returncode=rc, stdout=stdout, stderr="", duration=0.0)

    def _restore(self, argv):
        self.domains.add(Path(argv[-2]).stem)
        return self._said(argv)

    def _destroy(self, argv):
        if "destroy" in self.stuck or argv[2] not in self.domains:
            return self._said(argv, 1)
        self.domains.discard(argv[2])
        return self._said(argv)

    def _list(self, argv):
        return self._said(argv, int("xl list" in self.silent), "Name ID Mem VCPUs State Time(s)\nDomain-0 0 1 1 r 1.0\n" + "".join(
            f"{d} 42 1 1 p 1.0\n" for d in self.domains if "xl list" not in self.silent))

    def _domid(self, argv):
        return self._said(argv, 0, "42\n") if argv[2] in self.domains else self._said(argv, 1)

    def _lvs(self, argv):
        if "--select" in argv:
            return self._said(argv)
        return self._said(argv, int("lvs" in self.silent), "".join(f"  {v}\n" for v in self.volumes if "lvs" not in self.silent))

    def _lvcreate(self, argv):
        self.volumes.add(argv[argv.index("-n") + 1])
        return self._said(argv)

    def _lvremove(self, argv):
        name = Path(argv[-1]).name
        if "lvremove" in self.stuck or name in self.domains or name not in self.volumes:
            return self._said(argv, 5)
        self.volumes.discard(name)
        return self._said(argv)

    def _lvdisplay(self, argv):
        return self._said(argv, 0 if Path(argv[-1]).name in self.volumes else 5)


def one_job(tmp_path, host):
    """A daemon that has run one job: it, its table and what was free before."""
    d = TD.daemon(tmp_path, TD.FakeApi(queue=[TD.lease()]), r=host)
    table = d.start()
    before = table.free().vlans
    assert d._claim_once(table) is not None
    for t in d._workers:
        t.join(timeout=30)
    return d, table, before


@pytest.mark.parametrize("stuck", ["destroy", "lvremove"])
def test_a_withheld_vlan_is_used_again_once_its_clone_is_gone(tmp_path, stuck):
    host = Host(stuck=[stuck])
    d, table, before = one_job(tmp_path, host)
    assert table.free().vlans == before - 1 and table.withheld() == [1]

    # What was in the way still is
    d._reclaim_vlans({})
    assert table.free().vlans == before - 1

    # It is not, but whether anything is left cannot be told
    host.stuck.clear()
    for command in ("xl list", "lvs"):
        host.silent = {command}
        d._reclaim_vlans({})
        assert table.free().vlans == before - 1, f"`{command}` did not answer and the VLAN went back into use"

    host.silent = set()
    d._reclaim_vlans({})
    assert table.free() == table.total and table.withheld() == []
    assert host.domains == set() and host.volumes == {"ubuntu_sandbox"}


def test_a_vlan_a_job_holds_is_not_touched(tmp_path):
    host = Host()
    d = TD.daemon(tmp_path, r=host)
    table = d.start()
    held = table.acquire("a-job", 100)
    host.domains.add(f"ubuntu_sandbox-{held.vlan}-clone")
    d._reclaim_vlans({})
    assert host.domains and held.vlan not in table.withheld()


def test_a_volume_that_is_let_go_a_moment_later_leaves_the_vlan_clean(tmp_path, monkeypatch):
    """The wait is the clone builder's and the sweep's, `destroy_settle`."""
    host = Host(stuck=["lvremove"])
    host.script(("xl", "domid", CLONE), rc=1, times=1)
    lvremove = host._lvremove

    def let_go(argv):
        done = lvremove(argv)
        host.stuck.clear()
        return done
    host.hooks.insert(0, (("lvremove",), let_go))
    cfg = TS.config(tmp_path)
    cfg.waits = TS.T.Waits(settle=0.0, destroy_settle=10.0)
    cfg.config_dir.mkdir(parents=True, exist_ok=True)
    outcome = TS.S.Analysis(TS.FakeApi(), host, cfg).run(TS.FakeLease(), 1)
    assert outcome.cleanup_status == "clean" and host.volumes == {"ubuntu_sandbox"}
    assert len(host.find(("xl", "destroy"))) == 1 and len(host.find(("lvremove",))) == 2


def test_a_half_built_clone_that_would_not_go_withholds_the_vlan(tmp_path):
    """The next job on the VLAN may be another guest's, whose clone has another name."""
    host = Host(stuck=["lvremove"])
    host.script(("xl", "restore"), rc=1, stderr="no memory")
    d, table, before = one_job(tmp_path, host)
    assert CLONE in host.volumes
    assert table.free().vlans == before - 1
    host.stuck.clear()
    d._reclaim_vlans({})
    assert table.free() == table.total and CLONE not in host.volumes


def test_a_sweep_that_cannot_look_admits_nothing(tmp_path):
    host = Host()
    host.silent = {"lvs"}
    report = sweep.sweep(host, config_dir=tmp_path, vlans=range(1, 4))
    assert report.dirty_vlans == {1, 2, 3} and report.clean_vlans == set()
