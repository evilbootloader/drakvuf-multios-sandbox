"""The signatures on what a sample deletes: its own file, what it ran, many files, the history of PowerShell."""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection, PostprocessContext, PostprocessingConfig
from sandboxd.tests.windows_records import cape_analysis, fresh_loader, matched  # noqa: F401 - a fixture
from sandboxd.tests.windows_trace import CMD, DESKTOP, SAMPLE, SHELL, TEMP, Trace, device, g_strescape

pytestmark = pytest.mark.usefixtures("fresh_loader")

PROGRAM = b"MZ" + bytes(100)
WORD = "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE"


def api(trace, pid, method, *arguments, ret="0x1", module="KernelBase.dll"):
    """apimon's record of a call: `name=value`, by the names in hooks.txt. A text (`lp...`) is written as in a trace: its address, and in quotes."""
    pairs = [argument.partition("=")[::2] for argument in arguments]
    arguments = [f'{key}=0x1af52107fb0:"{g_strescape(value)}"' if key.startswith("lp") and not value.startswith("0x") else f"{key}={value}"
                 for key, value in pairs]
    trace.add("apimon", pid, method, Event="api_called", CLSID=None, Caller="0x7ff6a0001234", CallerKnown="no", ReturnValue=ret,
              FromModule=module, Arguments=list(arguments))
    return trace


def creates(trace, pid, line, image=None):
    """The API's record of a process that `pid` creates, `image` its lpApplicationName."""
    return api(trace, pid, "CreateProcessInternalW", "hUserToken=0x0", f"lpApplicationName={image}" if image else 'lpApplicationName=0x0:""',
               f"lpCommandLine={line}", "lpProcessAttributes=0x0", "lpThreadAttributes=0x0", "bInheritHandles=0x0", "dwCreationFlags=0x80000",
               "lpEnvironment=0x0", 'lpCurrentDirectory=0x0:""', "lpStartupInfo=0x5ca8ff040", "lpProcessInformation=0x5ca8ff028",
               "hRestrictedUserToken=0x0")


def disposed(trace, pid, path, operation="FileDispositionInformationEx"):
    """A deletion through a handle, without an API: filetracer's record."""
    trace.add("filetracer", pid, "NtSetInformationFile", Operation=operation, FileName=device(path), FileHandle="0x2c0",
              Flags="FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS", DeleteFile="0x1")
    return trace


def renamed(trace, pid, old, new):
    trace.add("filetracer", pid, "NtSetInformationFile", Operation="FileRenameInformationEx", FileSrc=device(old), FileDst="\\??\\" + new,
              FileHandle="0x2c0")
    return trace


def report(trace, tmp_path, name="sample.exe", content=PROGRAM, extracted=()):
    """The report of the trace, with the submitted file beside it. `extracted`: (path in the guest, content) of files the sample wrote."""
    job = tmp_path / f"job{len(list(tmp_path.iterdir()))}"
    (job / "extracted").mkdir(parents=True)
    (job / "trace.log").write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in trace.records))
    for n, (path, data) in enumerate(extracted, 1):
        (job / "extracted" / f"file.{n:06}.mm").write_bytes(data)
        (job / "extracted" / f"file.{n:06}.metadata").write_text(json.dumps(
            {"FileName": path, "PID": SAMPLE, "ProcessName": trace.name[SAMPLE], "SequenceNumber": n}))
    (tmp_path / name).write_bytes(content)
    return cape_analysis.run_cape(PostprocessContext(job, PostprocessingConfig(), TargetOs.WINDOWS),
                                  CapeConfigSection(capa=False, signatures=True, compress_trace=False), tmp_path / name)


# --- its own file ----------------------------------------------------------------------------------------------------------

OWN = DESKTOP + "\\sample.exe"


@pytest.mark.parametrize("how", ["DeleteFileW", "MoveFileWithProgressW", "by its handle", "renamed by its handle"])
def test_a_sample_that_deletes_itself_on_an_ordinary_job(tmp_path, how):
    """The first process of the trace is the shell of the launch, and the sample's file was compared with that."""
    trace = Trace().launched(OWN, "x")
    if how == "DeleteFileW":
        api(trace, SAMPLE, how, "lpFileName=c:\\users\\user\\desktop\\SAMPLE.EXE")
    elif how == "MoveFileWithProgressW":
        api(trace, SAMPLE, how, f"lpExistingFileName={OWN}", f"lpNewFileName={TEMP}\\x.tmp", "lpProgressRoutine=0x0", "lpData=0x0", "dwFlags=0x0")
    elif how == "by its handle":
        disposed(trace, SAMPLE, OWN)
    else:
        renamed(trace, SAMPLE, OWN, TEMP + "\\x.tmp")
    assert "deletes_self" in matched(report(trace, tmp_path))


@pytest.mark.parametrize("name", ["sample.bat", "sample.docx"])
def test_a_script_or_a_document_that_is_deleted(tmp_path, name):
    trace = Trace()
    if name.endswith(".bat"):
        trace.waits()
        disposed(trace, CMD, f"{DESKTOP}\\{name}")
    else:
        trace.waits()
        trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\{name}"')
        trace.loads(SAMPLE)
        disposed(trace, SAMPLE, f"{DESKTOP}\\{name}")
    assert "deletes_self" in matched(report(trace, tmp_path, name, b"PK\x03\x04" + bytes(60)))


def test_control_ordinary_deletions_are_not_of_itself(tmp_path):
    """An installer that clears its temporary files, one of them called as itself is."""
    trace = Trace().launched(OWN, "x")
    for n in range(4):
        disposed(trace, SAMPLE, f"{TEMP}\\is-{n}.tmp")
    disposed(trace, SAMPLE, TEMP + "\\sample.exe")
    assert "deletes_self" not in matched(report(trace, tmp_path))


def test_control_word_saving_a_document(tmp_path):
    """The old file is renamed away and the new one put in its place."""
    name = "letter.docx"
    trace = Trace().waits()
    trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\{name}"')
    trace.loads(SAMPLE)
    renamed(trace, SAMPLE, f"{DESKTOP}\\{name}", f"{DESKTOP}\\~WRL0001.tmp")
    renamed(trace, SAMPLE, f"{DESKTOP}\\~WRD0000.tmp", f"{DESKTOP}\\{name}")
    disposed(trace, SAMPLE, f"{DESKTOP}\\~WRL0001.tmp")
    found = matched(report(trace, tmp_path, name, b"PK\x03\x04" + bytes(60)))
    assert not {"deletes_self", "decoy_document"} & set(found)


def test_a_document_opened_by_a_program_is_a_decoy_and_the_submitted_one_is_none(tmp_path):
    trace = Trace().waits()
    trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\a.docx"')
    trace.loads(SAMPLE)
    api(trace, SAMPLE, "GetTickCount")
    assert "decoy_document" not in matched(report(trace, tmp_path, "a.docx", b"PK\x03\x04" + bytes(60)))
    trace = Trace().launched(OWN, "x")
    trace.create(SAMPLE, 7500, WORD, f'"{WORD}" /n "{TEMP}\\invoice.docx"')
    trace.loads(7500)
    api(trace, 7500, "GetTickCount")
    assert "decoy_document" in matched(report(trace, tmp_path))


# --- many files, and who is left out ---------------------------------------------------------------------------------------

MANY = [f"C:\\Users\\user\\Documents\\letter{n}.docx" for n in range(12)]


def deletes(trace, *paths):
    for path in paths:
        api(trace, SAMPLE, "DeleteFileW", f"lpFileName={path}")
    return trace


def test_a_sample_called_winword_deletes_many_files_as_any_other_does(tmp_path):
    trace = Trace().launched(TEMP + "\\winword.exe", "x")
    assert "anomalous_deletefile" in matched(report(deletes(trace, *MANY), tmp_path, "winword.exe"))


def test_control_the_office_of_the_guest_is_left_out(tmp_path):
    trace = Trace().waits()
    trace.create(CMD, SAMPLE, WORD, f'"{WORD}" /n "{DESKTOP}\\a.docx"')
    trace.loads(SAMPLE)
    assert "anomalous_deletefile" not in matched(report(deletes(trace, *MANY), tmp_path, "a.docx", b"PK\x03\x04" + bytes(60)))


def test_control_what_a_program_clears_away_of_its_own_is_not_counted(tmp_path):
    """An installer's temporary files, an updater's old version: the category alone makes a program Malicious."""
    trace = Trace().launched(DESKTOP + "\\setup.exe", "x")
    deletes(trace, *(f"{TEMP}\\nsa1.tmp\\{n}.dll" for n in range(12)), *(f"C:\\Program Files\\App\\old\\{n}.dll" for n in range(12)),
            *(f"C:\\Users\\user\\AppData\\Local\\App\\app-1.0\\{n}.dll" for n in range(12)), *MANY[:3])
    assert "anomalous_deletefile" not in matched(report(trace, tmp_path, "setup.exe"))


# --- a name in another letter case -----------------------------------------------------------------------------------------

HISTORY = "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt"


def test_a_program_that_was_run_is_deleted_under_another_spelling(tmp_path):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    trace.create(SAMPLE, 7500, DESKTOP + "\\Stage2.exe", f'"{DESKTOP}\\Stage2.exe" /q')
    trace.loads(7500)
    deletes(trace, DESKTOP.lower() + "\\stage2.EXE")
    assert "deletes_executed_files" in matched(report(trace, tmp_path))


def test_control_a_file_that_a_command_only_reads(tmp_path):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    trace.create(SAMPLE, 7500, "C:\\Windows\\System32\\tar.exe", f"tar -xf {DESKTOP}\\Data.TAR")
    trace.loads(7500)
    deletes(trace, DESKTOP + "\\data.tar")
    assert "deletes_executed_files" not in matched(report(trace, tmp_path))


@pytest.mark.parametrize("how", ["DeleteFileW", "by its handle", "started without a shell"])
def test_the_history_of_powershell_is_deleted(tmp_path, how):
    if how == "started without a shell":
        # A name cmd.exe cannot be given: the sample is the root of the trace
        trace = Trace(injected_file=DESKTOP + "\\sample.exe", injected=SAMPLE)
    else:
        trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    disposed(trace, SAMPLE, HISTORY) if how == "by its handle" else deletes(trace, HISTORY.lower())
    assert "deletes_consolehost_history" in matched(report(trace, tmp_path))


def test_control_another_file_of_that_folder(tmp_path):
    trace = Trace().launched(DESKTOP + "\\sample.exe", "x")
    assert "deletes_consolehost_history" not in matched(report(deletes(trace, HISTORY.replace("ConsoleHost", "Other")), tmp_path))
