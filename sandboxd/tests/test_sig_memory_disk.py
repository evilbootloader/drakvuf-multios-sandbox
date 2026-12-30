"""A disk written past the file system: by the control codes Windows has, through either function that sends them, on any name of the drive."""
from __future__ import annotations

import pytest

from sandboxd.tests.apimon_records import called
from sandboxd.tests.test_cape_noise import signed

READ_WRITE, READ = 0xC0100080, 0x80100080
ATA, ATA_DIRECT, SCSI, SCSI_DIRECT, MINIPORT = 0x4D02C, 0x4D030, 0x4D004, 0x4D014, 0x4D008    # ntddscsi.h, by CTL_CODE
DRIVE = "\\??\\PhysicalDrive0"


def opened(uid, name, access=READ_WRITE, handle=0x9C):
    return called(uid, 130, "NtCreateFile", CreateDisposition=1, DesiredAccess=access, outputs={"FileHandle": handle},
                  resolved={"ObjectAttributes": [f"FileName={name}"]})


def sent(uid, code, api="NtDeviceIoControlFile", handle=0x9C):
    if api == "DeviceIoControl":
        return called(uid, 130, api, ret=1, hDevice=handle, dwIoControlCode=code)
    return called(uid, 130, api, FileHandle=handle, IoControlCode=code)


@pytest.mark.parametrize("api", ["DeviceIoControl", "NtDeviceIoControlFile"])
@pytest.mark.parametrize("code", [ATA, ATA_DIRECT, SCSI, SCSI_DIRECT])
def test_sectors_written_by_a_pass_through_command(tmp_path, api, code):
    found, _ = signed(tmp_path, opened(0x20, DRIVE), sent(0x21, code, api))
    assert {"bootkit", "physical_drive_access", "suspicious_iocontrol_codes"} <= set(found)


def test_a_miniport_command(tmp_path):
    found, _ = signed(tmp_path, opened(0x20, DRIVE), sent(0x21, MINIPORT))
    assert {"physical_drive_access", "suspicious_iocontrol_codes"} <= set(found) and "bootkit" not in found


@pytest.mark.parametrize("name", ["\\??\\PhysicalDrive1", "\\Device\\Harddisk0\\DR0", "\\??\\GLOBALROOT\\Device\\Harddisk0\\DR0"])
def test_the_drive_by_its_other_names(tmp_path, name):
    assert "bootkit" in signed(tmp_path, opened(0x20, name), sent(0x21, SCSI_DIRECT))[0]


@pytest.mark.parametrize("code", [0x560000, 0x70050, 0x2D1080])
def test_the_disks_asked_for_through_ntdll_alone(tmp_path, code):
    assert "suspicious_iocontrol_codes" in signed(tmp_path, opened(0x20, "\\??\\C:", READ), sent(0x21, code))[0]


def test_control_what_ordinary_programs_ask_of_a_volume_and_a_file(tmp_path):
    """The codes of the recorded runs of curl, reg and bitsadmin: mount manager, console, AFD, network; a file saved; a disc burnt."""
    codes = (0x6D0008, 0x6D0034, 0x4D0008, 0x470807, 0x390008, 0x500016, 0x12003, 0x120013)
    found, _ = signed(tmp_path, opened(0x20, "\\??\\C:\\Users\\u\\a.txt"), *(sent(0x21 + i, code) for i, code in enumerate(codes)),
                      called(0x30, 130, "NtWriteFile", FileHandle=0x9C, Buffer="x", Length=512,
                             resolved={"FileHandle": ["FileName=\\Device\\HarddiskVolume2\\Users\\u\\a.txt"]}))
    assert not {"bootkit", "physical_drive_access", "suspicious_iocontrol_codes", "direct_hdd_access"} & set(found)
    assert "bootkit" not in signed(tmp_path, opened(0x20, "\\Device\\CdRom0"), sent(0x21, SCSI_DIRECT))[0]
    # a file on the volume whose name the drive's begins like
    assert "bootkit" not in signed(tmp_path, opened(0x20, "\\Device\\HarddiskVolume2\\a.bin"), sent(0x21, SCSI_DIRECT))[0]
