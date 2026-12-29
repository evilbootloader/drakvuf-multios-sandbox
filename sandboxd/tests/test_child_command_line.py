"""Which command line a Windows program really has (NV44).

procmon used to print the command line of a new process from its creator's
memory, read after the kernel had copied it: a creator that has the call's
handles written over the two strings, or changes them from another thread,
chose what the report said. The engine reads it from the new process now, once
as the kernel made it (`ChildCommandLine` of NtCreateUserProcess) and once as
the process begins to run (`ProcessStart`). The records are shaped like
procmon/win.cpp prints them: `PRINTED` is its own output, from the plugin run
over a made-up guest. A trace of an engine without these fields must give the
report it gave.
"""
from __future__ import annotations

import json

import pytest

from sandboxd.guests import TargetOs
from sandboxd.postprocessing.plugins.cape_plugin.behaviour import CapeOptions, Processes
from sandboxd.postprocessing.plugins.cape_plugin.trace_split import split_by_process
from sandboxd.tests.windows_trace import (
    CMD, DESKTOP, EXPLORER, HOST, SAMPLE, SERVICES_PID, SHELL, SVCHOST, Trace, USER_EXPLORER, WAITING, device,
    g_strescape, launchers, reported, written,
)

ME = DESKTOP + "\\sample.exe"
CHILD = 8100
#: "what the creator says", for a text nothing tampered with
SAME = object()


class Engine(Trace):
    """The trace of an engine that reads the new process. `old`: of one that does not."""

    def __init__(self, *args, old=False, hooks=True, **kw):
        self.old, self.hooks = old, hooks
        super().__init__(*args, **kw)

    def create(self, by, new, image, command_line=None, own=SAME, ran=SAME, own_image=SAME, runs=None, starts=True,
               **kw):
        """`command_line`, `image`: in the creator's memory after the call. `own`, `own_image`: what the kernel had
        copied into the child. `ran`: what is there as it begins to run. None: could not be read."""
        text = command_line if command_line is not None else f'"{image}"'
        own = text if own is SAME else own
        ran = own if ran is SAME else ran
        own_image = image if own_image is SAME else own_image
        super().create(by, new, image, text, runs=runs or own_image or image, **kw)
        if self.old:
            return
        told = self.hooks and own is not None
        self.records[-1].update(ChildPid=new if self.hooks else None, ChildImagePathName=own_image if told else None,
                                ChildCommandLine=g_strescape(own) if told else None)
        if starts and self.hooks:
            self.starts(new, ran, own_image)

    def starts(self, pid, command_line, image=None):
        self.add("procmon", pid, "ProcessStart", ImagePathName=None if command_line is None else image,
                 CommandLine=None if command_line is None else g_strescape(command_line))

    def run(self, tmp_path, **kw):
        """The report, and `calls`: {PID: its calls}, which the report has only while it is made."""
        results = super().run(tmp_path, **kw)
        split_by_process(tmp_path / "job", tmp_path / "logs", TargetOs.WINDOWS, scope=kw.get("scope", "sample"))
        results["calls"] = {p["process_id"]: list(p["calls"])
                            for p in Processes(str(tmp_path / "logs"), None, CapeOptions(), TargetOs.WINDOWS).run()}
        return results


def the_sample(**kw) -> Engine:
    return Engine(**kw).launched(ME, "")


def process(results, pid=CHILD) -> dict:
    [found] = [p for p in results["behavior"]["processes"] if p["process_id"] == pid]
    return found


def line(results, pid=CHILD) -> str:
    return process(results, pid)["environ"]["CommandLine"]


def commands(results) -> list:
    return results["behavior"]["summary"]["executed_commands"]


def executed(results) -> list:
    return [e["data"]["file"] for e in results["behavior"]["enhanced"] if e["event"] == "execute"]


def creation(results, pid=SAMPLE) -> dict:
    """The arguments of the sample's NtCreateUserProcess, as the call log has them."""
    [call] = [c for c in results["calls"][pid] if (c.get("syscall") or c.get("api")) == "NtCreateUserProcess"]
    return {a["name"]: a["value"] for a in call["arguments"]}


def said(results) -> str:
    return " ".join(f"{n['what']}: {n['why']} ({n['count']})" for n in results.get("incomplete", ())
                    if "command line" in n["what"])


NEW_KEYS = {"claimed_command_line", "created_command_line", "command_line_unread"}


# --- the ways a creator has to say something else ---------------------------------------------------

@pytest.mark.parametrize("creators, claimed", (
    # The handles written over the two Buffer fields: small numbers, no text there (variant i)
    ("", None),
    # Rewritten by another thread after the kernel copied them (variant ii)
    ("cmd.exe /c exit 3", "cmd.exe /c exit 3")))
def test_the_command_line_is_the_childs_whatever_its_creator_has_in_memory(tmp_path, creators, claimed):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, "" if not creators else SHELL, creators, own="cmd.exe /c exit 7", own_image=SHELL)
    trace.sets(CHILD, "ByTheChild")
    results = trace.run(tmp_path)

    child = process(results)
    assert line(results) == "cmd.exe /c exit 7" and child["process_name"] == "cmd.exe"
    assert child.get("claimed_command_line") == claimed
    assert not {"created_command_line", "command_line_unread", "claimed_path"} & set(child)
    assert "cmd.exe /c exit 7" in commands(results) and "cmd.exe /c exit 7" in executed(results)
    assert not any("exit 3" in c for c in commands(results) + executed(results))
    call = creation(results)
    assert call["CommandLine"] == "cmd.exe /c exit 7" and call.get("ClaimedCommandLine") == claimed
    assert call["ImagePathName"] == SHELL
    assert not said(results) and "ByTheChild" in written(results)


def test_a_command_line_replaced_before_the_process_ran_is_the_new_one_and_the_old_is_kept(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", ran="cmd.exe /c exit 7")
    results = trace.run(tmp_path)
    child = process(results)
    assert line(results) == "cmd.exe /c exit 7" and child["created_command_line"] == "cmd.exe /c exit 3"
    assert "claimed_command_line" not in child, "its creator's memory said what the kernel was given"
    assert commands(results)[-1] == "cmd.exe /c exit 7" and not any("exit 3" in c for c in commands(results))
    call = creation(results)
    assert (call["CommandLine"], call["CreatedCommandLine"]) == ("cmd.exe /c exit 7", "cmd.exe /c exit 3")


def test_a_thread_that_ran_before_the_main_one_does_not_decide(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", ran="cmd.exe /c exit 3")
    trace.starts(CHILD, "cmd.exe /c exit 7", SHELL)
    trace.starts(CHILD, None)
    results = trace.run(tmp_path)
    assert line(results) == "cmd.exe /c exit 7" and process(results)["created_command_line"] == "cmd.exe /c exit 3"
    assert not said(results) and "command_line_unread" not in process(results)


def test_all_three_can_be_different(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 1", own="cmd.exe /c exit 3", ran="cmd.exe /c exit 7")
    results = trace.run(tmp_path)
    child = process(results)
    assert (line(results), child["created_command_line"], child["claimed_command_line"]) == (
        "cmd.exe /c exit 7", "cmd.exe /c exit 3", "cmd.exe /c exit 1")


def test_a_name_that_is_not_the_file_keeps_its_own_claim(tmp_path):
    """Variant iii: the kernel gives the child the name and the command line its creator made up, and runs another
    file. The command line is then really the child's."""
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SVCHOST, "svchost.exe -k netsvcs", runs=DESKTOP + "\\payload.exe")
    results = trace.run(tmp_path)
    child = process(results)
    assert (child["process_name"], child["claimed_path"]) == ("payload.exe", SVCHOST)
    assert line(results) == "svchost.exe -k netsvcs" and not NEW_KEYS & set(child)


def test_a_process_made_from_a_section_has_a_command_line(tmp_path):
    """NtCreateProcessEx is given none: its creator writes the parameters into it, then starts its first thread."""
    trace = the_sample()
    trace.create_ex(SAMPLE, CHILD, DESKTOP + "\\ghost.exe")
    trace.starts(CHILD, "svchost.exe -k ghost", SVCHOST)
    results = trace.run(tmp_path)
    child = process(results)
    assert (child["process_name"], line(results)) == ("ghost.exe", "svchost.exe -k ghost") and not NEW_KEYS & set(child)
    assert "svchost.exe -k ghost" in commands(results) and DESKTOP + "\\ghost.exe" in commands(results)


def test_the_child_is_the_one_the_kernel_made_whatever_the_handle_says(tmp_path):
    """The creator's handle of explorer.exe where the child's was: NewPid is explorer.exe's."""
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 7", starts=False)
    trace.records[-1].update(NewPid=USER_EXPLORER, NewProcessHandle="0x90", NewTid=0)
    # another child of the same creator first: by its parent alone it would be taken for this one
    trace.create(SAMPLE, CHILD + 100, SHELL, "cmd.exe /c exit 5")
    trace.starts(CHILD, "cmd.exe /c exit 7", SHELL)
    trace.sets(CHILD, "ByTheChild")
    trace.sets(USER_EXPLORER, "ExplorersOwn")
    results = trace.run(tmp_path)
    assert line(results) == "cmd.exe /c exit 7" and line(results, CHILD + 100) == "cmd.exe /c exit 5"
    assert "ByTheChild" in written(results) and "ExplorersOwn" not in written(results)
    assert USER_EXPLORER not in reported(results) and not results["trace_split"]["transfers_unresolved"]


@pytest.mark.parametrize("hidden", ("wiped", "replaced", "read late", "behind another thread", "another name"))
def test_a_task_asked_for_with_a_hidden_command_line_is_the_samples(tmp_path, hidden):
    schtasks, task = "C:\\Windows\\System32\\schtasks.exe", 8200
    asks = f"schtasks.exe /create /tn t /tr {DESKTOP}\\job.exe /sc once"
    trace = the_sample()
    if hidden == "wiped":
        trace.create(SAMPLE, CHILD, "", "", own=asks, own_image=schtasks)
    elif hidden == "another name":
        trace.create(SAMPLE, CHILD, SVCHOST, asks, runs=schtasks)
    else:
        trace.create(SAMPLE, CHILD, schtasks, "schtasks.exe /query", ran={"replaced": asks, "read late": None}.get(hidden, SAME))
    if hidden in ("read late", "behind another thread"):
        trace.starts(CHILD, asks, schtasks)
    trace.running(900, SERVICES_PID, SVCHOST)
    trace.create(900, task, DESKTOP + "\\job.exe", DESKTOP + "\\job.exe")
    trace.sets(task, "ByTheTask")
    results = trace.run(tmp_path)
    assert "ByTheTask" in written(results)
    assert [f["target_pid"] for f in results["trace_split"]["followed"]] == [task]


DELETES, LISTS = "vssadmin.exe delete shadows /all /quiet", "vssadmin.exe list volumes"


NATIVE, WIN32 = ("NtCreateUserProcess", "CommandLine={}"), ("CreateProcessInternalW", 'lpCommandLine=0x5f8:"{}"')


@pytest.mark.parametrize("api, argument, creators, own, ran, matches", (
    *((*api, *texts) for api in (NATIVE, WIN32) for texts in (
        (LISTS, DELETES, SAME, True), (LISTS, LISTS, DELETES, True), (DELETES, DELETES, SAME, True),
        (DELETES, LISTS, SAME, False), (LISTS, LISTS, SAME, False))),
    (*NATIVE, "", DELETES, SAME, True)))        # the handles over the strings: a direct call's alone
def test_a_signature_reads_what_ran(tmp_path, api, argument, creators, own, ran, matches):
    """One that reads the call's CommandLine, which apimon has from the creator's memory too, as the call is entered."""
    trace = the_sample()
    trace.create(SAMPLE, CHILD, "C:\\Windows\\System32\\vssadmin.exe", creators, own=own, ran=ran)
    trace.add("apimon", SAMPLE, api, Event="api_called", CLSID=None, CalledFrom="0x1", ReturnValue="0x1",
              Arguments=[argument.format(creators or LISTS)])
    results = trace.run(tmp_path, signatures=True)
    assert ("deletes_shadow_copies" in {s["name"] for s in results["signatures"]}) == matches
    ran = own if ran is SAME else ran
    assert {c for c in commands(results) if "vssadmin" in c} == {ran}


def test_a_win32_function_keeps_its_own_argument_where_nobody_replaced_anything(tmp_path):
    """CreateProcess of a batch file is given the file; what runs is cmd.exe with it."""
    trace, file = the_sample(), f"{DESKTOP}\\a.bat"
    trace.create(SAMPLE, CHILD, SHELL, f'{SHELL} /c ""{file}" "')
    trace.add("apimon", SAMPLE, "CreateProcessInternalW", Event="api_called", CLSID=None, CalledFrom="0x1", ReturnValue="0x1",
              Arguments=['lpCommandLine=0x5f8:"{}"'.format(file.replace("\\", "\\\\"))])
    results = trace.run(tmp_path)
    [call] = [c for c in results["calls"][SAMPLE] if c.get("api") == "CreateProcessInternalW"]
    assert {a["name"]: a["value"] for a in call["arguments"]}["CommandLine"] == file
    assert commands(results)[-2:] == [f'{SHELL} /c ""{file}" "', file]


# --- what cannot be read is said ---------------------------------------------------------------------

def test_one_read_later_is_as_good(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 7", own=None)
    trace.loads(CHILD)
    trace.starts(CHILD, "cmd.exe /c exit 7", SHELL)
    results = trace.run(tmp_path)
    assert line(results) == "cmd.exe /c exit 7" and not NEW_KEYS & set(process(results)) and not said(results)


def test_one_never_read_is_not_the_creators_word_for_a_fact(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", own=None)
    trace.loads(CHILD)
    results = trace.run(tmp_path)
    child = process(results)
    assert line(results) == "" and child["command_line_unread"] is True
    assert child["claimed_command_line"] == "cmd.exe /c exit 3" and "created_command_line" not in child
    # The signatures and the timeline have it all the same: a match on it is worth more than none
    assert "cmd.exe /c exit 3" in commands(results)
    assert "only their creator's word" in said(results) and said(results).endswith("(1)")


def test_what_it_was_given_is_kept_where_what_it_ran_with_cannot_be_read(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", ran=None)
    child = process(trace.run(tmp_path))
    assert child["command_line_unread"] is True and child["created_command_line"] == "cmd.exe /c exit 3"
    assert child["environ"]["CommandLine"] == "" and "claimed_command_line" not in child


def test_an_engine_that_could_not_place_its_hooks_says_so_for_every_process(tmp_path):
    """... and the launch is recognised as sandboxd's all the same."""
    trace = the_sample(hooks=False)
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3")
    trace.loads(CHILD)
    results = trace.run(tmp_path)
    assert launchers(results) == [CMD, HOST, WAITING]
    assert all(process(results, pid)["command_line_unread"] for pid in (SAMPLE, CHILD))
    assert process(results)["claimed_command_line"] == "cmd.exe /c exit 3"
    assert said(results).endswith("(2)"), "the launch's are not the sample's"


def test_a_process_that_never_ran_has_the_one_it_was_given(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", starts=False)
    trace.add("procmon", CHILD, "MmCleanProcessAddressSpace", ExitPid=CHILD)
    results = trace.run(tmp_path)
    assert line(results) == "cmd.exe /c exit 3" and not NEW_KEYS & set(process(results)) and not said(results)


def test_a_creation_that_failed_is_no_process_and_not_unread(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 3", starts=False)
    trace.records[-1].update(Status="0xc0000022", NewProcessHandle="0x0", NewPid=SAMPLE, ChildPid=None,
                             ChildImagePathName=None, ChildCommandLine=None)
    trace.sets(SAMPLE, "After")
    results = trace.run(tmp_path)
    assert CHILD not in reported(results) and not said(results) and not NEW_KEYS & set(process(results, SAMPLE))
    assert creation(results)["CommandLine"] == "cmd.exe /c exit 3" and "ChildPid" not in creation(results)
    assert "After" in written(results)


def test_a_process_from_before_the_trace_is_not_unread(tmp_path):
    trace = Engine(injected_file=ME, injected=SAMPLE)
    trace.sets(SAMPLE, "ByTheSample")
    results = trace.run(tmp_path)
    assert line(results, SAMPLE) == "" and not NEW_KEYS & set(process(results, SAMPLE)) and not said(results)


# --- ordinary programs ---------------------------------------------------------------------------------

BATCH = f'{SHELL} /c ""{DESKTOP}\\a b\\run me.bat" 1 "2 3""'
ORDINARY = (
    (SHELL, "cmd.exe /c exit 7"),
    (SHELL, f'"{SHELL}" /c "dir "C:\\Program Files" & echo ^"x^" %PATH%"'),
    ("C:\\Program Files\\Some App\\app.exe", '"C:\\Program Files\\Some App\\app.exe" --a="b c" \\'),
    (SHELL, BATCH),                                                          # CreateProcess on a .bat
    ("C:\\Windows\\SysWOW64\\cmd.exe", '"C:\\Windows\\System32\\cmd.exe" /c ver'),       # a 32-bit creator's
    ("\\??\\C:\\Windows\\system32\\conhost.exe", "\\??\\C:\\Windows\\system32\\conhost.exe 0xffffffff -ForceV1"),
    (ME, f'"{ME}" '),                                                           # explorer.exe's trailing blank
    (ME, f'"{ME}" \u00e9\u4e2d \U0001F600 \t100%'),
    (ME, ""),
    (ME, "x " * 16000))


@pytest.mark.parametrize("old", (False, True), ids=("engine", "old engine"))
@pytest.mark.parametrize("image, command", ORDINARY, ids=range(len(ORDINARY)))
def test_an_ordinary_program_claims_nothing(tmp_path, image, command, old):
    """In what the new engine adds, and in the report: the same as from an old engine's trace."""
    trace = the_sample(old=old)
    trace.create(SAMPLE, CHILD, image, command)
    trace.loads(CHILD)
    results = trace.run(tmp_path)
    assert not NEW_KEYS & set(process(results)) and "claimed_path" not in process(results) and not said(results)
    call = creation(results)
    assert call["CommandLine"] == command
    assert not {n for n in call if "Claimed" in n or "Created" in n or "Child" in n}
    assert commands(results)[-1] == (command.strip() or image) == executed(results)[-1]


CONSOLE = "\\??\\C:\\Windows\\system32\\conhost.exe"
CONSOLE_FILE = "\\Device\\HarddiskVolume2\\Windows\\System32\\conhost.exe"


@pytest.mark.parametrize("ran", ("0x4", "0x4 -ForceV1", "0x1a8"))
def test_a_console_host_with_its_handle_put_in_claims_nothing(tmp_path, ran):
    """Windows writes the handle over the 0xffffffff of every one (each of 11 in a clone, 2026-12-25). The report has the text
    it always had, by which signatures know a console host."""
    def run(name, old):
        trace = the_sample(old=old)
        trace.create(SAMPLE, CHILD, CONSOLE, f"{CONSOLE} 0xffffffff -ForceV1", ran=f"{CONSOLE} {ran}", runs=CONSOLE_FILE)
        trace.loads(CHILD)
        results = trace.run(tmp_path / name)
        assert not NEW_KEYS & set(process(results)) and not said(results)
        return line(results), commands(results), executed(results)
    assert run("new", False) == run("old", True)


@pytest.mark.parametrize("image, given, ran", (
    # It hosts a program: that is a command line someone wrote
    (CONSOLE_FILE, f"{CONSOLE} 0xffffffff -ForceV1", f"{CONSOLE} --headless cmd.exe /c exit 3"),
    (CONSOLE_FILE, f"{CONSOLE} 0xffffffff -ForceV1", f"{CONSOLE} 0x4 cmd.exe"),
    (CONSOLE_FILE, f"{CONSOLE} 0xffffffff -ForceV1 & calc", f"{CONSOLE} 0x4"),
    # Another program by that name
    (f"{DESKTOP}\\conhost.exe", f"{CONSOLE} 0xffffffff -ForceV1", f"{CONSOLE} 0x4")))
def test_any_other_change_to_a_console_hosts_command_line_is_shown(tmp_path, image, given, ran):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, image, given, ran=ran, runs=image)
    trace.loads(CHILD)
    results = trace.run(tmp_path)
    assert process(results)["created_command_line"] == given
    assert line(results).split() == ran.split()


def test_a_service_is_an_ordinary_program(tmp_path):
    trace = the_sample()
    trace.create(SERVICES_PID, 9000, SVCHOST, f"{SVCHOST} -k netsvcs -p -s BITS")
    results = trace.run(tmp_path, scope="all")
    assert line(results, 9000) == f"{SVCHOST} -k netsvcs -p -s BITS"
    assert not any(NEW_KEYS & set(p) for p in results["behavior"]["processes"]) and not said(results)


def strip_the_new(records) -> list:
    return [{k: v for k, v in r.items() if not k.startswith("Child")} for r in records if r.get("Method") != "ProcessStart"]


@pytest.mark.parametrize("handed_off", (False, True))
def test_the_report_of_an_ordinary_run_is_the_one_an_old_engine_gives(tmp_path, handed_off):
    def run(name, old):
        trace = Engine()
        trace.handed_off(ME) if handed_off else trace.launched(ME, "a 'b' \"c d\"")
        trace.create(SAMPLE, CHILD, SHELL, BATCH)
        trace.loads(CHILD)
        trace.exits(CHILD)
        if old:
            trace.records = strip_the_new(trace.records)
        results = trace.run(tmp_path / name)
        behavior = results["behavior"]
        return ([{k: v for k, v in p.items() if k != "calls"} for p in behavior["processes"]],
                [(pid, c.get("syscall") or c.get("api"), c["arguments"]) for pid, calls in results["calls"].items() for c in calls],
                behavior["summary"], executed(results), results.get("incomplete"), launchers(results))
    assert run("new", False) == run("old", True)


def test_the_record_of_a_start_is_no_call(tmp_path):
    trace = the_sample()
    trace.create(SAMPLE, CHILD, SHELL, "cmd.exe /c exit 7")
    results = trace.run(tmp_path)
    assert results["calls"][CHILD] == [], "it is listed, though it made no call the trace has"
    assert not any("ProcessStart" in (c.get("syscall"), c.get("api")) for calls in results["calls"].values() for c in calls)


# --- the engine's own output ------------------------------------------------------------------------------

#: The plugin's output (procmon/win.cpp over a made-up guest), variant i, then a suspended child whose command line was
#: replaced: PID 130 creates 230 and 260
PRINTED = r"""
{"Plugin":"procmon","TimeStamp":"1000.015000","PID":130,"PPID":100,"TID":131,"UserId":0,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\u\\Desktop\\sample.exe","Method":"NtCreateUserProcess","EventUID":"0x10f","Status":"0x0","NewProcessHandle":"0x0","NewPid":130,"NewThreadHandle":"0x0","NewTid":131,"CommandLine":"","ImagePathName":"","DllPath":"","CWD":"\\Users\\u","Bitness":64,"ChildPid":230,"ChildImagePathName":"C:\\Windows\\System32\\cmd.exe","ChildCommandLine":"cmd.exe /c exit 7"}
{"Plugin":"procmon","TimeStamp":"1000.015000","PID":230,"PPID":130,"TID":231,"UserId":0,"ProcessName":"\\Device\\HarddiskVolume2\\Windows\\System32\\cmd.exe","Method":"ProcessStart","EventUID":"0x10f","ImagePathName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c exit 7"}
{"Plugin":"procmon","TimeStamp":"1000.027000","PID":130,"PPID":100,"TID":131,"UserId":0,"ProcessName":"\\Device\\HarddiskVolume2\\Users\\u\\Desktop\\sample.exe","Method":"NtCreateUserProcess","EventUID":"0x11b","Status":"0x0","NewProcessHandle":"0x204","NewPid":260,"NewThreadHandle":"0x208","NewTid":261,"CommandLine":"\\\"cmd.exe\\\" /c \\\"exit 3\\\"  \\303\\251","ImagePathName":"C:\\Windows\\System32\\cmd.exe","DllPath":"","CWD":"\\Users\\u","Bitness":64,"ChildPid":260,"ChildImagePathName":"C:\\Windows\\System32\\cmd.exe","ChildCommandLine":"\\\"cmd.exe\\\" /c \\\"exit 3\\\"  \\303\\251"}
{"Plugin":"procmon","TimeStamp":"1000.028000","PID":260,"PPID":130,"TID":261,"UserId":0,"ProcessName":"\\Device\\HarddiskVolume2\\Windows\\System32\\cmd.exe","Method":"ProcessStart","EventUID":"0x11c","ImagePathName":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c \\\"exit 7\\\""}
"""


def test_the_records_as_the_engine_prints_them(tmp_path):
    trace = Engine(injected_file="C:\\Users\\u\\Desktop\\sample.exe", injected=130)
    trace.records += [json.loads(r) for r in PRINTED.strip().splitlines()]
    results = trace.run(tmp_path)
    assert line(results, 230) == "cmd.exe /c exit 7" and not NEW_KEYS & set(process(results, 230))
    child = process(results, 260)
    assert child["created_command_line"] == '"cmd.exe" /c "exit 3"  \u00e9' and "claimed_command_line" not in child
    assert commands(results)[-1] == 'cmd.exe /c "exit 7"' and child["parent_id"] == 130
    assert device(SHELL).endswith("cmd.exe") and child["process_name"] == "cmd.exe" and EXPLORER not in commands(results)
