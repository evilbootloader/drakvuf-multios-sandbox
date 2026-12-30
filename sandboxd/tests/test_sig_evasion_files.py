"""What a program makes of a file's attributes and times is read where a report has it, on the kernel's side: the call itself has a pointer."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_evasion_patterns import Asks, module_loader, signature_class  # noqa: F401 - a fixture
from sandboxd.tests.windows_records import NR, VOLUME, matched

NR.setdefault("NtQueryInformationFile", 17)
NR.setdefault("NtQueryFullAttributesFile", 338)
UNCHANGED, HIDDEN, SYSTEM = 1833029933770, "FILE_ATTRIBUTE_HIDDEN", "FILE_ATTRIBUTE_SYSTEM"
HOME = VOLUME + "\\Users\\u\\"
DLL, DLL_CREATED = VOLUME + "\\Windows\\System32\\rpcss.dll", 0x651916E3


class Files(Asks):
    """The records of w-d3 and w-bits3 (2026-12-29) for FileBasicInformation: filetracer/win.cpp print_basic_file_info."""

    def _times(self, name, created, written, attributes):
        return {"Operation": "FileBasicInformation", "FileName": name, "CreationTime": created, "LastAccessTime": UNCHANGED, "LastWriteTime": written,
                "ChangeTime": UNCHANGED, "FileAttributes": attributes}

    def sets(self, name, created=UNCHANGED, written=UNCHANGED, attributes="0", ret="0x0"):
        fields = self._times(name, created, written, attributes) if ret == "0x0" else {"Operation": "FileBasicInformation", "FileName": name, "Status": ret}
        return self.set_information(4, fields, name, ret=ret)

    def reads(self, name, created, written=1700000000):
        self.service("NtQueryInformationFile", {"FileHandle": "0x1f8", "FileName": name, "IoStatusBlock": "0x5ffd20", "FileInformation": "0x5ffd30", "Length": "0x28",
                                                "FileInformationClass": "0x4"},
                     ("filetracer", {**self._times(name, created, written, "FILE_ATTRIBUTE_ARCHIVE"), "FileHandle": "0x1f8"}))
        return self.api("NtQueryInformationFile", ["FileHandle=0x1f8", f"FileName={name}", "IoStatusBlock=0x5ffd20", "FileInformation=0x5ffd30", "Length=0x28",
                                                   "FileInformationClass=0x4"])

    def makes(self, name, attributes):
        """`create`, with other attributes than those of a plain file."""
        before = len(self.records)
        self.create(name)
        for record in self.records[before:]:
            number = {HIDDEN: "0x2", SYSTEM: "0x4"}[attributes]
            if record["Plugin"] == "syscall":
                record["FileAttributes"] = number
            elif record["Plugin"] == "apimon":
                record["Arguments"] = [f"FileAttributes={number}" if a.startswith("FileAttributes=") else a for a in record["Arguments"]]
            elif record["Plugin"] == "filetracer":
                record["FileAttributes"] = attributes
        return self


def found(trace, tmp_path):
    results = trace.run(tmp_path)
    assert not results["statistics"]["signature_failures"]
    return matched(results)


@pytest.mark.parametrize("name, attributes, severity", (("AppData\\Roaming\\a.exe", HIDDEN, 3), ("a.vbs", f"{HIDDEN} | {SYSTEM} | FILE_ATTRIBUTE_ARCHIVE", 3),
                                                        ("repo\\.git", HIDDEN, 1), ("notes.dat", SYSTEM, 1)))
def test_a_file_that_is_hidden_after_it_was_made(tmp_path, module_loader, name, attributes, severity):  # noqa: F811
    """SetFileAttributes, `attrib +h`. Git hides its folder so, and setups their data."""
    got = found(Files(direct=True).sets(HOME + name, attributes=attributes), tmp_path)["stealth_file"]
    assert got["severity"] == severity and {"file": "C:\\Users\\u\\" + name} in got["data"]


@pytest.mark.parametrize("name", ("AppData\\Local\\Temp\\a.doc.exe", "AppData\\Local\\Temp\\a.xls\n.exe", "AppData\\Roaming\\Microsoft\\Templates\\~$Normal.dotm.exe", "a.dat"))
@pytest.mark.parametrize("attributes", (HIDDEN, SYSTEM))
def test_a_file_that_is_made_hidden(tmp_path, module_loader, name, attributes):  # noqa: F811
    assert found(Files(direct=True).makes(HOME + name, attributes), tmp_path)["stealth_file"]["severity"] == 3


def test_control_a_plain_file_a_refused_call_and_the_temporary_documents_of_office(tmp_path, module_loader):  # noqa: F811
    trace = Files(direct=True).sets(HOME + "a.exe", attributes="FILE_ATTRIBUTE_NORMAL").sets(HOME + "b.exe").sets(HOME + "c.exe", ret="0xc0000022")
    trace.create(HOME + "d.exe").makes(HOME + "AppData\\Local\\Temp\\~$report.docx", HIDDEN).makes(HOME + "AppData\\Roaming\\Microsoft\\Templates\\~$Normal.dotm", HIDDEN)
    assert "stealth_file" not in found(trace, tmp_path)


@pytest.mark.parametrize("name, lock", (("~$port.docx", True), ("~$report.docx", True), ("~$", False), ("xxreport.docx", False), ("a.docx", False), ("~$x", False)))
def test_the_lock_file_of_the_document_that_is_the_sample(tmp_path, module_loader, name, lock):  # noqa: F811
    found(Files(direct=True).create(HOME + "a.txt"), tmp_path)
    signature = signature_class("stealth_file")({"info": {"package": "docx"}, "target": {"file": {"name": "report.docx"}}})
    signature.stealth_files, signature.created_hidden = ["C:\\Users\\u\\Desktop\\" + name], True
    assert bool(signature.on_complete()) is not lock


@pytest.mark.parametrize("written", (UNCHANGED, 1700000000))
def test_a_file_with_the_time_of_creation_of_one_of_windows_own(tmp_path, module_loader, written):  # noqa: F811
    got = found(Files(direct=True).reads(DLL, DLL_CREATED).sets(HOME + "AppData\\Roaming\\a.exe", DLL_CREATED, written), tmp_path)["mimics_filetime"]
    assert {"mimic_source": "C:\\Windows\\System32\\rpcss.dll", "mimic_dest": "C:\\Users\\u\\AppData\\Roaming\\a.exe"} in got["data"]


def test_the_times_can_be_asked_for_by_name_too(tmp_path, module_loader):  # noqa: F811
    """GetFileAttributes: the loader asks so for every library, and the record has the times."""
    trace = Files(direct=True)
    trace.service("NtQueryAttributesFile", {"ObjectAttributes": "0x5ffd40", "FileInformation": "0x5ffd60", "FileName": "\\??\\C:\\Windows\\explorer.exe"},
                  ("filetracer", {**trace._times("\\??\\C:\\Windows\\explorer.exe", 1690000000, 1690000001, "FILE_ATTRIBUTE_ARCHIVE"),
                                  "ObjectAttributes": "OBJ_CASE_INSENSITIVE"}))
    assert "mimics_filetime" in found(trace.sets(HOME + "a.exe", 1690000000), tmp_path)


def test_control_a_copy_a_file_from_an_archive_and_a_time_put_back(tmp_path, module_loader):  # noqa: F811
    """CopyFile gives the copy the original's last change and leaves its creation; an archive has times of its own; an update puts back a file's own."""
    trace = Files(direct=True).reads(DLL, DLL_CREATED).sets(HOME + "rpcss.dll", UNCHANGED, 1700000000).sets(HOME + "zlib.h", 1500000000, 1500000000)
    trace.reads(HOME + "b.exe", 1600000000).sets(HOME + "c.exe", 1600000000).sets(DLL, DLL_CREATED)
    for unchanged in (2**64 - 11644473600, UNCHANGED):          # 0 and -1, by filetracer's windows_tick_to_unix
        trace.reads(DLL, unchanged).sets(HOME + "d.exe", unchanged, unchanged)
    assert "mimics_filetime" not in found(trace, tmp_path)
