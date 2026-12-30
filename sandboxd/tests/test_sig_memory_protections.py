"""Memory that is writable and executable, whatever else its protection says, and refused requests for it."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_cape_noise import signed
from sandboxd.tests.test_sig_memory_unbacked import CLR, FRAMEWORK, RW, RWX, allocated, compiled, protected

RWX_FOUND, PROBES = "injection_rwx", "injection_module_stomping_probing"
CONFLICT = 0xC0000018


def rwx(tmp_path, *records):
    """The signature looks at programs and archives of them only."""
    sample = tmp_path / "sample.exe"
    sample.write_bytes(b"MZ" + bytes(64))
    return RWX_FOUND in signed(tmp_path, *records, sample=sample)[0]


@pytest.mark.parametrize("protection, does", [(RWX, True), (RWX | 0x200, True), (RWX | 0x100, True), (RWX | 0x40000000, True), (0x20, False),
                                              (RW | 0x200, False), (0x120, False)])
def test_a_modifier_does_not_hide_it(tmp_path, protection, does):
    assert rwx(tmp_path, allocated(0x20, protection=protection)) is does
    assert rwx(tmp_path, protected(0x20, protection)) is does
    probes = [allocated(0x20 + i, protection=protection, base=0x7FF800000000 + i * 0x10000, ret=CONFLICT) for i in range(6)]
    assert (PROBES in signed(tmp_path, *probes)[0]) is does


def test_control_a_refusal_and_calls_that_worked(tmp_path):
    assert not rwx(tmp_path, protected(0x20, RWX, ret=0xC0000045))
    assert PROBES not in signed(tmp_path, *(allocated(0x20 + i) for i in range(6)))[0]


def test_control_the_code_of_a_dotnet_program(tmp_path):
    """The compiler of .NET asks for it; shellcode in a program that has one does too, by itself."""
    known = [{**r, "Caller": hex(CLR + 0x100)} if r.get("Method") == "NtAllocateVirtualMemory" else r for r in compiled(0x21, FRAMEWORK)]
    assert not rwx(tmp_path, *known)
    assert not rwx(tmp_path, *compiled(0x21, FRAMEWORK))
    assert rwx(tmp_path, *known, allocated(0x28, caller=0x7FF6A0001234, base=0x2F0000))
