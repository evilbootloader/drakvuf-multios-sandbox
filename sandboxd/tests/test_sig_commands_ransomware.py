"""The signatures that take a sample for ransomware or a wiper: what it encrypts with, what it does to files that were there, and its note."""
from __future__ import annotations

import pytest

from sandboxd.tests.test_sig_commands_deleted import api, creates, disposed, renamed, report
from sandboxd.tests.windows_records import fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import DESKTOP, SAMPLE, TEMP, Trace, device

pytestmark = pytest.mark.usefixtures("fresh_loader")

OWN = DESKTOP + "\\sample.exe"
DOCUMENTS = "C:\\Users\\user\\Documents"


def running(image):
    """A trace in which the sample's process runs `image`."""
    return Trace().launched(image, "x")


# --- encryption ------------------------------------------------------------------------------------------------------------

def encrypts(trace, times):
    for n in range(times):
        api(trace, SAMPLE, "CryptEncrypt", "hKey=0x1f0a20", "hHash=0x0", "Final=0x0", "dwFlags=0x0", f'pbData=0x2000:"block{n}"',
            "pdwDataLen=0x5ff000", "dwBufLen=0x1000", module="cryptsp.dll")
    return trace


def ksecdd(trace, times, code):
    for n in range(times):
        api(trace, SAMPLE, "NtDeviceIoControlFile", "FileHandle=0x180", "FileName=\\Device\\KsecDD", "Event=0x0", "ApcRoutine=0x0", "ApcContext=0x0",
            "IoStatusBlock=0x5ca8fd0a0", f"IoControlCode={code}", f"InputBuffer={0x20000 + n:#x}", "InputBufferLength=0x68", "OutputBuffer=0x5ca8fd0b0",
            "OutputBufferLength=0x68", ret="0x0", module="cryptbase.dll")
    return trace


@pytest.mark.parametrize("image, found", [(TEMP + "\\chrome.exe", True), ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", False)])
def test_a_browser_is_left_out_by_where_it_is_installed_and_not_by_its_name(tmp_path, image, found):
    seen = matched(report(ksecdd(encrypts(running(image), 200), 60, "0x39000e"), tmp_path, "chrome.exe"))
    assert {"mass_data_encryption", "kernel_crypto_driver_abuse"} & set(seen) == ({"mass_data_encryption", "kernel_crypto_driver_abuse"} if found else set())


def test_control_random_numbers_and_the_list_of_algorithms_are_no_encryption(tmp_path):
    """What the recorded harmless programs ask of the device."""
    assert "kernel_crypto_driver_abuse" not in matched(report(ksecdd(ksecdd(running(OWN), 60, "0x390400"), 60, "0x390008"), tmp_path))


# --- backups ---------------------------------------------------------------------------------------------------------------

BACKUPS = {"deletes_shadow_copies", "deletes_system_state_backup"}


def commands(tmp_path, *lines, name="sample.exe", api_too=False):
    """The names of the signatures that match a sample which starts these commands. Without `api_too` the kernel's record is the only one, as of a
    process made by a system call of the sample's own."""
    trace = running(OWN)
    for n, line in enumerate(lines):
        image = "C:\\Windows\\System32\\" + line.split()[0].strip('"').rsplit("\\", 1)[-1].removesuffix(".exe") + ".exe"
        if api_too:
            creates(trace, SAMPLE, line)
        trace.create(SAMPLE, 7500 + 8 * n, image, line)
        trace.loads(7500 + 8 * n)
    return set(matched(report(trace, tmp_path, name)))


@pytest.mark.parametrize("line, found", [
    ("vssadmin delete shadows /all /quiet", {"deletes_shadow_copies"}),
    ('"C:\\Windows\\System32\\VSSADMIN.EXE"  Resize ShadowStorage /for=c: /on=c: /maxsize=401MB', {"deletes_shadow_copies"}),
    ("powershell -c \"Get-WmiObject Win32_ShadowCopy | % { $_.Delete() }\"", {"deletes_shadow_copies"}),
    ("wbadmin.exe DELETE catalog -quiet", {"deletes_system_state_backup"}),
    # an administrator who looks at them, and a file called so
    ("vssadmin list shadows", set()), ("wbadmin get versions", set()), ("cmd /c delete-old.cmd C:\\catalog\\2025", set())])
def test_backups_deleted_by_a_process_that_only_the_kernel_saw(tmp_path, line, found):
    assert commands(tmp_path, line, api_too=not found) & BACKUPS == found


def test_backups_deleted_through_the_api_mark_the_call(tmp_path):
    assert BACKUPS <= commands(tmp_path, "vssadmin delete shadows /all", "wbadmin delete systemstatebackup", api_too=True)


# --- files that were there -------------------------------------------------------------------------------------------------

def touched(trace, path, found=True, pid=SAMPLE):
    """An open for writing: filetracer's record, with what the kernel says it did (FILE_OPENED or FILE_CREATED)."""
    trace.add("filetracer", pid, "NtCreateFile", FileName="\\??\\" + path, FileHandle="0x2c0", ObjectAttributes="OBJ_CASE_INSENSITIVE",
              IoStatusBlock=1 if found else 2, DesiredAccess="FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE", FileAttributes="FILE_ATTRIBUTE_NORMAL",
              ShareAccess="FILE_SHARE_READ", CreateDisposition="FILE_OPEN_IF", CreateOptions="FILE_SYNCHRONOUS_IO_NONALERT", Status="0x0")
    return trace


def wrote(trace, path, text=None):
    """A write: filetracer's record, and with `text` the API's of the same call. Not escaped again: `text` is as apimon prints it."""
    where = path if path.startswith("\\") else device(path)
    trace.add("filetracer", SAMPLE, "NtWriteFile", FileName=where, FileHandle="0x2c0")
    if text is not None:
        api(trace, SAMPLE, "NtWriteFile", "FileHandle=0x2c0", f"FileName={where}", "Event=0x0", "ApcRoutine=0x0", "ApcContext=0x0", "IoStatusBlock=0x5ffd20",
            f'Buffer=0x1c0000:"{text}"', f"Length={len(text):#x}", "ByteOffset=0x0", "Key=0x0", ret="0x0")
    return trace


FILES = "ransomware_file_modifications"


def tags(trace, tmp_path):
    found = matched(report(trace, tmp_path)).get(FILES)
    return found["description"].partition(": ")[2] if found else None


@pytest.mark.parametrize("change, tag", [
    ("in place", "overwrites_existing_files"), ("a new ending", "appends_new_extensions_to_files(.locked)"), ("an address", "appends_email_to_filenames"),
    ("into a folder called temp", "appends_new_extensions_to_files(.locked)")])
def test_what_is_done_to_files_that_were_there(tmp_path, change, tag):
    trace = running(OWN)
    for n in range(40):
        path = f"{DOCUMENTS}\\{n}.docx"
        touched(trace, path)
        if change == "in place":
            wrote(trace, path)
        else:
            folder = DOCUMENTS + "\\temp" if "temp" in change else DOCUMENTS
            renamed(trace, SAMPLE, path, f"{folder}\\{n}.docx" + (".[a@x.example].z" if "address" in change else ".locked"))
    assert tag in tags(trace, tmp_path)


def test_control_programs_that_write_hundreds_of_files(tmp_path):
    """An archiver, a synchronisation that gives a finished download its name and clears the rest away, an updater, and a browser's own files."""
    trace = running(OWN)
    for n in range(120):
        wrote(touched(trace, f"{DOCUMENTS}\\site\\@app\\{n}.js", found=False), f"{DOCUMENTS}\\site\\@app\\{n}.js")
        part = f"{DOCUMENTS}\\{n}.docx.part"
        wrote(touched(trace, part, found=False), part)
        renamed(trace, SAMPLE, part, f"{DOCUMENTS}\\{n}.docx")
        wrote(trace, f"{DOCUMENTS}\\{n}.docx")
        disposed(touched(trace, f"{DOCUMENTS}\\.sync\\{n}", found=False), SAMPLE, f"{DOCUMENTS}\\.sync\\{n}")
        wrote(touched(trace, f"C:\\Program Files\\App\\{n}.dll"), f"C:\\Program Files\\App\\{n}.dll")
        wrote(touched(trace, f"C:\\Users\\user\\AppData\\Local\\App\\{n}.db"), f"C:\\Users\\user\\AppData\\Local\\App\\{n}.db")
    assert tags(trace, tmp_path) is None


@pytest.mark.parametrize("size, found, hit", [("0x0", True, True), ("0x2000", True, False), ("0x0", False, False)])
def test_files_that_are_emptied(tmp_path, size, found, hit):
    """An editor sets the size it writes, and a program empties the file it has just made."""
    trace = running(OWN)
    for n in range(12):
        path = f"{DOCUMENTS}\\{n}.docx"
        touched(trace, path, found)
        trace.add("filetracer", SAMPLE, "NtSetInformationFile", Operation="FileEndOfFileInformation", FileHandle="0x2c0", FileName=device(path), FileSize=int(size, 16))
    assert ("wiper_file_eof_truncation" in matched(report(trace, tmp_path))) is hit


def test_the_recycle_bin_of_this_windows(tmp_path):
    name = "ransomware_recyclebin"
    assert name in matched(report(disposed(running(OWN), SAMPLE, "C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$RABCDEF.docx"), tmp_path))
    assert name not in matched(report(disposed(running(OWN), SAMPLE, DOCUMENTS + "\\recycler.docx"), tmp_path))


# --- the note --------------------------------------------------------------------------------------------------------------

NOTE = ("All of your files are encrypted. To get them back, install Tor Browser and pay with Bitcoin. Do not rename anything. "
        "Write to the address below within three days, or the price doubles.")


def utf16(text):
    return "".join(c + "\\x00" for c in text)


@pytest.mark.parametrize("where, pieces", [
    (DESKTOP + "\\note.txt", [NOTE]), (DESKTOP + "\\note.txt", [utf16(NOTE)]), (DESKTOP + "\\note.txt", [NOTE[n:n + 9] for n in range(0, len(NOTE), 9)]),
    ("\\Device\\Harddisk0\\DR0", [NOTE]), ("\\??\\PhysicalDrive1", [NOTE])], ids=["whole", "utf-16", "pieces", "disk", "second disk"])
def test_a_note_however_it_is_written(tmp_path, where, pieces):
    trace = running(OWN)
    for text in pieces:
        wrote(trace, where, text)
    found = matched(report(trace, tmp_path))["ransomware_message"]
    assert [e["beginning_of_ransom_message"] for e in found["data"] if "beginning_of_ransom_message" in e][0].startswith("All of your files are encr")


@pytest.mark.parametrize("coding", ["utf-8", "utf-16"])
def test_a_note_that_only_the_copy_of_the_file_has(tmp_path, coding):
    path = DESKTOP + "\\note.txt"
    results = report(wrote(touched(running(OWN), path, found=False), path), tmp_path, extracted=[(device(path), NOTE.encode(coding))])
    assert "ransomware_message" in matched(results)


READMES = {
    DOCUMENTS + "\\7-zip\\readme.txt": "7-Zip is an archiver. It can encrypt and decrypt archives with AES-256. Keep the key: a private key or a code cannot be recovered. " * 2,
    "C:\\Program Files\\App\\privacy.html": "Your data is encrypted before it leaves your computer, and so are your files. Bitcoin is accepted as a payment. " * 2,
    "C:\\Users\\user\\AppData\\Local\\Temp\\is-1A2B.tmp\\license.txt": "Your data is yours. A payment is due at once. We encrypt your documents. " * 3,
}


def test_control_the_documentation_of_ordinary_programs(tmp_path):
    trace = running(OWN)
    for path, text in READMES.items():
        wrote(trace, path, text)
    assert "ransomware_message" not in matched(report(trace, tmp_path))


@pytest.mark.parametrize("name, same, hit", [("readme.txt", True, True), ("readme.txt", False, False), ("how_to_decrypt.txt", False, True)])
def test_one_note_in_many_directories(tmp_path, name, same, hit):
    """An archive has a readme.txt in many directories, each of them another."""
    trace = running(OWN)
    for n in range(6):
        wrote(trace, f"{DOCUMENTS}\\{n}\\{name}", "Read this first." if same else f"Part {n} of the source code.")
    assert ("mass_ransom_note_drop" in matched(report(trace, tmp_path))) is hit
