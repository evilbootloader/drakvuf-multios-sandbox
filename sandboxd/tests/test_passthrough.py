"""The display card an analysis can ask for (sandboxd/passthrough.py).

Every Dom0 command is faked and sysfs is a directory in tmp_path, laid out as
Dom0's is: `/sys/bus/pci/devices/<bdf>` links into the tree of ports, and the
port above a device has `reset_subordinate`.
"""

from __future__ import annotations

import importlib.util
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sandboxd import clone as C  # noqa: E402
from sandboxd import daemon as D  # noqa: E402
from sandboxd import passthrough as P  # noqa: E402
from sandboxd import stages as S  # noqa: E402
from sandboxd import timing  # noqa: E402
from sandboxd.guests import TargetOs  # noqa: E402
from sandboxd.tests.fake import FakeRunner  # noqa: E402

CARD, AUDIO = "0000:01:00.0", "0000:01:00.1"
SETTING = "01:00.0@4,01:00.1@5"
CLONE, ORIGIN = "windows_sandbox-1-clone", "windows_sandbox"
FIRMWARE, REWRITTEN = b"\x55\xaa the vendor's", b"\x55\xaa a sample's"
KEPT, KEPT_FLASH = "0000-01-00.0.rom", "0000-01-00.0.flash"
CARDS_OWN = b" and the card's own part"


def config_space(*, msi: bool) -> bytes:
    """A capability list as the card has it: power management, then MSI."""
    raw = bytearray(256)
    raw[0x06] = 0x10
    raw[0x34] = 0x60
    raw[0x60:0x64] = bytes([0x01, 0x68, 0x03, 0x00])
    raw[0x68:0x6c] = bytes([0x05, 0x00, 0x81 if msi else 0x80, 0x00])
    return bytes(raw)


@pytest.fixture
def sysfs(tmp_path):
    port = tmp_path / "devices" / "pci0000:00" / "0000:00:01.0"
    bus = tmp_path / "bus"
    bus.mkdir()
    for bdf in (CARD, AUDIO):
        (port / bdf).mkdir(parents=True)
        (port / bdf / "config").write_bytes(config_space(msi=False))
        (port / bdf / "vendor").write_text("0x10de\n")
        (bus / bdf).symlink_to(port / bdf)
    (port / "0000:00:01.0:pcie001").mkdir()     # a port service, not a device
    (port / "reset_subordinate").write_text("")
    (port / CARD / "rom").touch()               # the audio function has none
    return SimpleNamespace(bus=bus, port=port, reset=port / "reset_subordinate",
                           flash=FIRMWARE, own=CARDS_OWN)


@pytest.fixture
def device(sysfs, tmp_path, monkeypatch):
    """The card, with the copies of its firmware that runbook 19 §2 makes. Until
    it is reset it shows the originals, whatever is in its flash."""
    def shown():
        rom, own = (sysfs.flash, sysfs.own) if sysfs.reset.read_text() == "1" else (FIRMWARE, CARDS_OWN)
        if isinstance(rom, OSError):
            raise rom
        return rom, own

    monkeypatch.setattr(P, "read_rom", lambda _device: shown()[0])
    monkeypatch.setattr(P, "read_flash", lambda _device, size: b"".join(shown())[:size])
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / KEPT).write_bytes(FIRMWARE)
    (tmp_path / "state" / KEPT_FLASH).write_bytes(FIRMWARE + CARDS_OWN)
    return P.Passthrough(P.parse(SETTING), firmware=tmp_path / "state", sysfs=sysfs.bus)


def assignable(runner: FakeRunner, *bdfs, **kw) -> FakeRunner:
    return runner.script(("xl", "pci-assignable-list"),
                         stdout="".join(f"{b} \n" for b in bdfs), **kw)


# --- the setting -------------------------------------------------------------

def test_the_setting_names_each_function_and_its_guest_slot():
    assert P.parse(SETTING) == (P.Function(CARD, 4), P.Function(AUDIO, 5))
    assert P.parse(" 0000:01:00.0@4 ") == (P.Function(CARD, 4),)
    assert P.parse("") == ()


@pytest.mark.parametrize("text", [
    "01:00.0", "01:00.0@0", "01:00.0@32", "1:0.0@4", "01:00.8@4", "01:00.0@4;rm",
    "01:00.0@4,01:00.0@5", "01:00.0@4,01:00.1@4",
])
def test_a_setting_that_is_not_one_stops_the_daemon_naming_the_variable(text):
    with pytest.raises(SystemExit, match="SANDBOXD_PASSTHROUGH_WINDOWS"):
        P.configured("SANDBOXD_PASSTHROUGH_WINDOWS", text)


# --- giving it to a clone ----------------------------------------------------

def test_the_device_is_reset_and_then_attached_in_its_slots(device, sysfs):
    runner = assignable(FakeRunner(), CARD, AUDIO)
    device.attach(runner, 42)

    assert sysfs.reset.read_text() == "1"
    assert [c.argv for c in runner.calls if c.argv[1] == "pci-attach"] == [
        ("xl", "pci-attach", "42", f"{CARD}@4"), ("xl", "pci-attach", "42", f"{AUDIO}@5")]


def test_a_device_dom0_holds_is_neither_reset_nor_attached(device, sysfs):
    runner = assignable(FakeRunner(), AUDIO)
    with pytest.raises(P.PassthroughError, match=CARD):
        device.attach(runner, 42)

    assert sysfs.reset.read_text() == ""
    assert not [c for c in runner.calls if c.argv[1] == "pci-attach"]


def test_a_port_shared_with_a_device_in_use_is_never_reset(device, sysfs):
    """The reset takes everything behind the port with it: with Dom0's network
    card there, the first Windows job would cut the host off."""
    other = sysfs.port / "0000:02:00.0"
    other.mkdir()
    (other / "config").write_bytes(b"")
    with pytest.raises(P.PassthroughError, match="0000:02:00.0"):
        device.attach(assignable(FakeRunner(), CARD, AUDIO), 42)
    assert sysfs.reset.read_text() == ""


# --- whether the guest's driver has it ---------------------------------------

def test_started_is_the_drivers_message_interrupt(device, sysfs):
    assert not device.started()
    (sysfs.port / CARD / "config").write_bytes(config_space(msi=True))
    assert device.started()


def test_a_capability_list_that_loops_or_is_cut_short_is_not_started():
    looped = bytearray(config_space(msi=False))
    looped[0x69] = 0x60
    assert not P._interrupts_on(bytes(looped))
    assert not P._interrupts_on(config_space(msi=True)[:0x68])
    assert not P._interrupts_on(b"")


# --- taking it back ----------------------------------------------------------

def test_it_is_waited_for_and_reset_after_the_domain_is_gone(device, sysfs, monkeypatch):
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    runner = assignable(FakeRunner(), times=2)
    assignable(runner, CARD, AUDIO)
    device.give_back(runner)

    assert sysfs.reset.read_text() == "1"
    assert len(runner.calls) == 3


# --- its firmware ------------------------------------------------------------

def test_a_card_whose_firmware_changed_is_given_to_no_clone(device, sysfs, tmp_path):
    """Whoever changed it: a VM started by hand can have had the card since."""
    sysfs.flash = REWRITTEN
    runner = assignable(FakeRunner(), CARD, AUDIO)
    with pytest.raises(P.FirmwareError, match="CHANGED"):
        device.attach(runner, 42)

    assert not [c for c in runner.calls if c.argv[1] == "pci-attach"]
    assert "CHANGED" in device.problem(runner)
    saved, = (tmp_path / "state").glob("*.changed-*.rom")
    assert saved.read_bytes() == REWRITTEN
    assert (tmp_path / "state" / KEPT).read_bytes() == FIRMWARE


def test_a_change_outside_what_the_host_would_boot_is_noticed_too(device, sysfs, tmp_path):
    sysfs.own = REWRITTEN + CARDS_OWN[len(REWRITTEN):]
    with pytest.raises(P.FirmwareError, match="flash of .* CHANGED"):
        device.give_back(assignable(FakeRunner(), CARD, AUDIO))
    saved, = (tmp_path / "state").glob("*.changed-*")
    assert saved.suffix == ".flash" and saved.read_bytes() == FIRMWARE + sysfs.own


def test_only_nvidias_cards_are_asked_for_their_whole_flash(device, sysfs, tmp_path):
    """Another maker's registers mean something else at that address."""
    (sysfs.port / CARD / "vendor").write_text("0x1002\n")
    (tmp_path / "state" / KEPT_FLASH).unlink()
    device.attach(assignable(FakeRunner(), CARD, AUDIO), 42)
    assert device.withdrawn is None


@pytest.mark.parametrize("why,gone", [
    ("no copy of the option ROM", KEPT), ("no copy of the flash", KEPT_FLASH), ("cannot be read", None)])
def test_a_firmware_that_cannot_be_compared_is_refused_like_a_changed_one(
        device, sysfs, tmp_path, why, gone):
    """A guest can make its ROM unreadable, so that is no reason to go on."""
    if gone:
        (tmp_path / "state" / gone).unlink()
    else:
        sysfs.flash = OSError(5, "Input/output error")
    with pytest.raises(P.FirmwareError, match=why):
        device.give_back(assignable(FakeRunner(), CARD, AUDIO))
    assert device.withdrawn


def test_the_changed_firmware_is_refused_when_there_is_no_room_to_keep_it(
        device, sysfs, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    sysfs.flash = REWRITTEN
    monkeypatch.setattr(P.Passthrough, "reset", lambda self: sysfs.reset.write_text("1"))
    monkeypatch.setattr(Path, "write_bytes", full)
    with pytest.raises(P.FirmwareError, match="CHANGED"):
        device.give_back(assignable(FakeRunner(), CARD, AUDIO))


def test_the_rom_is_shown_only_while_it_is_read(tmp_path):
    lines = ["0x0 0x0 0x0"] * 6 + ["0x53000000 0x5307ffff 0x46200"]
    (tmp_path / "resource").write_text("\n".join(lines))
    (tmp_path / "rom").touch()
    assert P.read_rom(tmp_path) == b"1", "sysfs shows the ROM after a 1 is written"
    assert (tmp_path / "rom").read_text() == "0"


def test_the_copy_in_dom0s_memory_is_not_taken_for_the_cards(tmp_path):
    """The kernel shows that one for the boot display when the host's firmware
    left it there. It is of the last boot: a rewritten card would pass."""
    lines = ["0x0 0x0 0x0"] * 6 + ["0xc0000 0xdffff 0x212"]
    (tmp_path / "resource").write_text("\n".join(lines))
    (tmp_path / "rom").touch()
    with pytest.raises(OSError, match="CSM"):
        P.read_rom(tmp_path)


@pytest.fixture
def registers(tmp_path):
    """A card's first memory region with a flash of 8 KiB in it, twice, and
    what a card answers past it."""
    chip = bytes(i * 7 % 251 for i in range(8192))
    with open(tmp_path / "resource0", "wb") as f:
        f.truncate(16 << 20)
        f.seek(0x300000)
        f.write(chip * 2 + bytes.fromhex("0011dfba") * ((0x100000 - 2 * len(chip)) // 4))
    config = bytearray(256)
    config[0x04] = 0x02
    (tmp_path / "config").write_bytes(config)
    return SimpleNamespace(path=tmp_path, chip=chip, config=config)


def test_the_flash_is_read_from_the_cards_registers(registers):
    assert P.read_flash(registers.path, 8192) == registers.chip


@pytest.mark.parametrize("size", [0, 100, 0x101000])
def test_no_other_register_is_read_for_a_copy_of_another_size(registers, size):
    """Reading some registers of a card does something to it. 0 would be all."""
    with pytest.raises(OSError, match="not the size of a flash"):
        P.read_flash(registers.path, size)


@pytest.mark.parametrize("at,value,why", [(0x04, 0x00, "turned off"), (0x50, 0x01, "video memory")])
def test_a_card_that_does_not_show_its_flash_is_not_compared(registers, at, value, why):
    registers.config[at] = value
    (registers.path / "config").write_bytes(registers.config)
    with pytest.raises(OSError, match=why):
        P.read_flash(registers.path, 8192)


# --- the copies (scripts/gpu-firmware.py) ------------------------------------

def script():
    spec = importlib.util.spec_from_file_location("gpu_firmware", ROOT / "scripts" / "gpu-firmware.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def nvidia_flash(rom_at: int = 0x800, size: int = 0x4000) -> bytes:
    """A flash as the chip has it: the header, whose table's second word is
    where the option ROM is, and the option ROM."""
    chip = bytearray(i * 7 % 251 for i in range(size))
    chip[:8] = b"NVGI" + (0x80 << 16 | 1 << 8).to_bytes(4, "little")
    chip[0x84:0x88] = rom_at.to_bytes(4, "little")
    chip[0x800:0x800 + len(FIRMWARE)] = FIRMWARE
    return bytes(chip)


def test_one_chip_is_taken_out_of_the_window(registers):
    assert script().one_chip(P.read_flash(registers.path, P.FLASH_WINDOW)) == registers.chip


def test_the_chips_order_starts_with_its_header():
    chip = nvidia_flash()
    assert script().chip_order(chip[0x800:] + chip[:0x800]) == chip


@pytest.mark.parametrize("shown,why", [
    (FIRMWARE * 100, "no NVGI header"),
    (nvidia_flash(rom_at=0x900)[0x800:] + nvidia_flash(rom_at=0x900)[:0x800], "not this order"),
])
def test_an_order_that_is_not_understood_is_not_guessed(shown, why):
    """It would be written to a chip."""
    with pytest.raises(ValueError, match=why):
        script().chip_order(shown)


def test_the_copies_are_what_sandboxd_then_compares_with(
        tmp_path, sysfs, registers, monkeypatch, capsys):
    card = sysfs.port / CARD
    for name in ("config", "resource0"):
        (card / name).write_bytes((registers.path / name).read_bytes())
    monkeypatch.setattr(P, "read_rom", lambda _device: registers.chip[:512])
    monkeypatch.setattr(P, "SYSFS", sysfs.bus)
    module = script()
    monkeypatch.setattr(module, "Runner", lambda: assignable(FakeRunner(), CARD, AUDIO))
    kept = tmp_path / "kept"
    kept.mkdir()
    module.save("01:00.0", kept)

    assert (kept / KEPT_FLASH).read_bytes() == registers.chip
    module.check("01:00.0", kept)
    with pytest.raises(ValueError, match="already there"):
        module.save("01:00.0", kept)
    (kept / KEPT_FLASH).write_bytes(registers.chip[:-1] + b"?")
    with pytest.raises(P.FirmwareError, match="flash of .* CHANGED"):
        module.check("01:00.0", kept)
    with pytest.raises(ValueError, match="to compare with"):
        module.check("01:00.1", kept)


# --- the clone ---------------------------------------------------------------

def spec(tmp_path, device, *, iommu=True) -> C.CloneSpec:
    cfg = tmp_path / f"{ORIGIN}.cfg"
    cfg.write_text("name = 'x'\nmemory = 8192\n" + ('passthrough = "enabled"\n' if iommu else ""))
    state = tmp_path / f"{ORIGIN}.bak"
    state.write_bytes(b"saved")
    return C.CloneSpec(origin=ORIGIN, vlan=1, config=cfg, saved_state=state, passthrough=device)


def ready(runner: FakeRunner) -> FakeRunner:
    runner.script(("xl", "domid", CLONE), rc=1, times=1)
    runner.script(("lvdisplay", f"/dev/vg-root/{ORIGIN}"), rc=0)
    runner.script(("lvdisplay", f"/dev/vg-root/{CLONE}"), rc=1)
    runner.script(("xl", "domid", CLONE), stdout="42\n", times=1)
    return runner


def builder(runner, tmp_path) -> C.CloneBuilder:
    return C.CloneBuilder(runner, lock_dir=tmp_path, config_dir=tmp_path, settle=0)


def test_a_clone_gets_its_memory_types_and_the_device_while_it_is_paused(tmp_path, device):
    runner = assignable(ready(FakeRunner()), CARD, AUDIO)
    builder(runner, tmp_path).build(spec(tmp_path, device))

    argvs = [c.argv for c in runner.calls]
    restore = next(i for i, a in enumerate(argvs) if a[:3] == ("xl", "restore", "-p"))
    types = argvs.index(tuple(C.argv_memory_types(42)))
    attach = argvs.index(("xl", "pci-attach", "42", f"{CARD}@4"))
    assert restore < types < attach
    assert not [a for a in argvs if a[1] == "unpause"]


@pytest.mark.parametrize("line,wanted", [
    ('passthrough = "enabled"', True), ("passthrough = 'share_pt'", True),
    ('passthrough = "disabled"', False), ('#passthrough = "enabled"', False), ("", False),
])
def test_only_a_guest_with_an_iommu_has_its_memory_types_recomputed(tmp_path, line, wanted):
    s = spec(tmp_path, None, iommu=False)
    s.config.write_text(f"name = 'x'\n{line}\n")
    runner = ready(FakeRunner())
    builder(runner, tmp_path).build(s)
    assert (tuple(C.argv_memory_types(42)) in [c.argv for c in runner.calls]) is wanted


def test_a_template_without_an_iommu_costs_no_clone(tmp_path, device):
    runner = assignable(ready(FakeRunner()), CARD, AUDIO)
    with pytest.raises(C.CloneError) as caught:
        builder(runner, tmp_path).build(spec(tmp_path, device, iommu=False))
    assert caught.value.stage == "precheck"
    assert not [c for c in runner.calls if c.argv[0] == "lvcreate"]


def test_a_failed_attach_leaves_no_clone_behind(tmp_path, device):
    runner = assignable(ready(FakeRunner()), CARD, AUDIO)
    runner.script(("xl", "domid", CLONE), stdout="42\n", times=1)
    runner.script(("xl", "domid", CLONE), rc=1)
    runner.script(("xl", "pci-attach"), rc=1, stderr="already in use")
    with pytest.raises(C.CloneError, match="already in use") as caught:
        builder(runner, tmp_path).build(spec(tmp_path, device))

    assert caught.value.stage == "passthrough"
    argvs = [c.argv for c in runner.calls]
    assert argvs.index(("xl", "destroy", CLONE)) < argvs.index(
        ("lvremove", "-f", f"/dev/vg-root/{CLONE}"))


# --- the job -----------------------------------------------------------------

class Beat:
    def __init__(self):
        self.cancelled = threading.Event()
        self.console_wanted = threading.Event()


GPU = SimpleNamespace(use_gpu=True, job_id="job-with-the-card")


def config(tmp_path, device, **kw) -> S.Config:
    return S.Config(config_dir=tmp_path, repo_root=tmp_path, passthrough=device, **kw)


@pytest.fixture(autouse=True)
def anchors(monkeypatch):
    monkeypatch.setattr(S.config, "INJECTION_PID_WINDOWS_GPU", 4956)
    monkeypatch.setattr(S.config, "INJECTION_PID_WINDOWS_GPU_NETCFG", 800)


def analysis(tmp_path, runner, device) -> S.Analysis:
    return S.Analysis(None, runner, config(tmp_path, device).for_gpu())


def test_a_job_with_the_card_has_a_template_and_anchors_of_its_own(tmp_path, device):
    """The ordinary template's PIDs belong to another saved state: injecting
    into them reaches whatever has that number there, or nothing."""
    plain = config(tmp_path, device)
    gpu = plain.for_gpu()

    assert plain.origin(TargetOs.WINDOWS) == "windows_sandbox"
    assert gpu.origin(TargetOs.WINDOWS) == "windows_gpu_sandbox"
    assert gpu.saved_state(TargetOs.WINDOWS).name == "windows_gpu_sandbox.bak"
    assert gpu.injection_pids == {TargetOs.WINDOWS: 4956}
    assert gpu.netcfg_pids == {TargetOs.WINDOWS: 800}
    assert gpu.passthrough is plain.passthrough, "one card, one lock"


def test_the_guest_runs_until_its_driver_has_the_device(tmp_path, device, sysfs):
    runner = FakeRunner()
    a = analysis(tmp_path, runner, device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    space = sysfs.port / CARD / "config"
    timer = threading.Timer(0.2, space.write_bytes, [config_space(msi=True)])
    timer.start()
    a._await_device(SimpleNamespace(clone_domain=CLONE, job_id="j"), Beat())
    timer.join()

    assert device.started()
    assert [c.argv for c in runner.calls] == [("xl", "unpause", CLONE)]


def test_a_driver_that_never_starts_fails_the_job(tmp_path, device, monkeypatch):
    """A report made without the card looks the same as one made with it."""
    monkeypatch.setattr(timing, "PASSTHROUGH_BUDGET", 0.0)
    a = analysis(tmp_path, FakeRunner(), device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    with pytest.raises(C.CloneError) as caught:
        a._await_device(SimpleNamespace(clone_domain=CLONE, job_id="j"), Beat())
    assert caught.value.stage == "passthrough"


@pytest.mark.parametrize("has_card,os_", [(False, TargetOs.WINDOWS), (True, TargetOs.UBUNTU)])
def test_a_job_that_asks_where_there_is_no_card_fails_before_any_clone(
        tmp_path, device, has_card, os_):
    a = analysis(tmp_path, FakeRunner(), device if has_card else None)
    with pytest.raises(C.CloneError, match="no display card"):
        a._take_device(GPU, os_, Beat())


def test_a_second_job_waits_for_the_first_and_can_be_cancelled(tmp_path, device):
    runner = assignable(FakeRunner(), CARD, AUDIO)
    first, second = analysis(tmp_path, runner, device), analysis(tmp_path, runner, device)
    first._take_device(GPU, TargetOs.WINDOWS, Beat())

    cancelled = Beat()
    cancelled.cancelled.set()
    with pytest.raises(S.Cancelled):
        second._take_device(GPU, TargetOs.WINDOWS, cancelled)
    # It never had the device, so its teardown must not take it from the first.
    second._return_device()
    assert device.lock.locked()

    waiting = threading.Thread(target=second._take_device, args=(GPU, TargetOs.WINDOWS, Beat()))
    waiting.start()
    time.sleep(0.05)
    assert waiting.is_alive()
    first._return_device()
    waiting.join(timeout=5)
    assert not waiting.is_alive() and second._device is device


def test_a_device_that_does_not_come_back_is_said_on_the_job_and_frees_the_turn(
        tmp_path, device, monkeypatch):
    monkeypatch.setattr(P, "RETURN_BUDGET", 0.0)
    a = analysis(tmp_path, assignable(FakeRunner(), AUDIO), device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    assert a._destroy(None, 3) == [], "the clone is gone, and its VLAN was withheld for the card"
    assert "did not come back" in a._card_note and CARD in a._card_note
    assert not device.lock.locked() and device.withdrawn is None


def test_a_card_that_cannot_be_reset_is_withdrawn_and_costs_no_vlan(tmp_path, device, sysfs):
    """It stays assignable, so every later job would be given it, fail, and
    take one more VLAN with it."""
    runner = assignable(FakeRunner(), CARD, AUDIO)
    d = daemon(tmp_path, runner, device)
    assert d._offer_gpu() is True and d._gpu_free() is True
    a = analysis(tmp_path, runner, device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    device.attach(runner, 42)
    sysfs.reset.unlink()
    sysfs.reset.mkdir()             # there, and a write to it fails

    assert a._destroy(None, 3) == []
    assert "reset" in a._card_note and not device.lock.locked()
    assert d._gpu_free() is False and "reset" in device.withdrawn
    with pytest.raises(P.PassthroughError, match="reset"):
        device.attach(runner, 43)
    # A restart does not offer it again either
    device.withdrawn = None
    assert d._offer_gpu() is False


def test_a_job_that_changed_the_firmware_says_so_and_leaves_a_clean_vlan(
        tmp_path, device, sysfs, caplog):
    """A dirty teardown would withhold the VLAN of a clone that is gone."""
    runner = assignable(FakeRunner(), CARD, AUDIO)
    a = analysis(tmp_path, runner, device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    device.attach(runner, 42)
    sysfs.flash = REWRITTEN

    assert a._destroy(None, 3) == []
    assert "CHANGED" in a._card_note
    assert GPU.job_id in caplog.text
    assert not device.lock.locked()


def test_a_job_that_was_refused_the_card_is_not_said_to_have_changed_it(
        tmp_path, device, sysfs, caplog):
    sysfs.flash = REWRITTEN
    runner = assignable(FakeRunner(), CARD, AUDIO)
    a = analysis(tmp_path, runner, device)
    a._take_device(GPU, TargetOs.WINDOWS, Beat())
    with pytest.raises(P.FirmwareError):
        device.attach(runner, 42)

    a._return_device()
    assert a._card_note is None and GPU.job_id not in caplog.text
    assert not device.lock.locked()


def test_a_job_that_did_not_ask_is_as_it_was(tmp_path, device):
    runner = FakeRunner()
    a = S.Analysis(None, runner, config(tmp_path, device))
    a._take_device(SimpleNamespace(use_gpu=False), TargetOs.WINDOWS, Beat())
    a._await_device(SimpleNamespace(clone_domain=CLONE, job_id="j"), Beat())
    a._return_device()
    assert runner.calls == [] and not device.lock.locked()


# --- the daemon --------------------------------------------------------------

def daemon(tmp_path, runner, device, *, saved=True) -> D.Daemon:
    d = D.Daemon.__new__(D.Daemon)
    d._runner, d._cfg = runner, config(tmp_path, device)
    d._gpu_offered, d._gpu_jobs = False, set()
    if saved:
        (tmp_path / "state").mkdir(exist_ok=True)
        (tmp_path / "state" / "windows_gpu_sandbox.bak").write_bytes(b"saved")
    return d


def test_the_card_is_offered_only_with_a_template_for_it(tmp_path, device):
    runner = assignable(FakeRunner(), CARD, AUDIO)
    assert daemon(tmp_path, runner, device, saved=False)._offer_gpu() is False
    assert daemon(tmp_path, runner, None)._offer_gpu() is False
    assert daemon(tmp_path, runner, device)._offer_gpu() is True


def test_the_card_is_not_free_while_any_domain_has_it(tmp_path, device):
    """Xen is asked, so a VM started by hand counts and not only our clones."""
    runner = FakeRunner()
    assignable(runner, CARD, AUDIO, times=3)    # the offer, and free twice
    assignable(runner)                          # then a VM has it
    d = daemon(tmp_path, runner, device)
    assert d._gpu_free() is False and runner.calls == []
    d._offer_gpu()
    assert d._gpu_free() is True
    d._gpu_jobs.add("a job that is still fetching its sample")
    assert d._gpu_free() is False
    d._gpu_jobs.clear()
    assert d._gpu_free() is True
    assert d._gpu_free() is False


def test_a_card_someone_has_at_startup_is_still_offered(tmp_path, device, monkeypatch):
    """The golden VM has it while it is being tuned, and gives it back."""
    monkeypatch.setattr(P, "RETURN_BUDGET", 0.0)
    runner = assignable(FakeRunner(), times=2)
    assignable(runner, CARD, AUDIO)
    d = daemon(tmp_path, runner, device)
    assert d._offer_gpu() is True
    assert d._gpu_free() is False
    assert d._gpu_free() is True


def test_a_card_whose_firmware_changed_is_not_offered_at_startup(tmp_path, device, sysfs):
    """What a daemon that was killed during a job finds when it is back."""
    sysfs.flash = REWRITTEN
    d = daemon(tmp_path, assignable(FakeRunner(), CARD, AUDIO), device)
    assert d._offer_gpu() is False
    assert d._gpu_free() is False


def test_a_card_whose_firmware_changed_is_withdrawn_from_the_form(tmp_path, device, sysfs):
    """Said as not free, it would be waited for: the platform takes jobs for it
    for as long as a host is registered with one."""
    said, refuse = [], [True]

    def register(**kw):
        if refuse:
            refuse.pop()
            raise D.ProtocolError("503")
        said.append(kw)

    d = daemon(tmp_path, assignable(FakeRunner(), CARD, AUDIO), device)
    d._api, d._registration = SimpleNamespace(register=register), {"total_slots": 2}
    assert d._offer_gpu() is True
    d._withdraw_gpu()
    assert refuse, "nothing is wrong with it yet"

    sysfs.flash = REWRITTEN
    with pytest.raises(P.FirmwareError):
        device.give_back(d._runner)
    assert d._gpu_free() is False
    for _ in range(3):      # refused, said, and not said again
        d._withdraw_gpu()
    assert said == [{"total_slots": 2, "gpu": False}]
