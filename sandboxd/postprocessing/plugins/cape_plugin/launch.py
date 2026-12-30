"""Which processes are sandboxd's own launch of the sample, not the sample.

**Told by what sandboxd ran, not by what a process looks like.** Everything a
process shows can be the sample's choice: its name, its last exec, the names
and the command lines of its children. Until 2026-12-24 a root that ended as
`sh` with a `sleep 5` beneath it was the launch on every guest, and so was a
Linux sample that did just that.

Where the guest has no exec (GuestPaths.shell_stays), the sample is started by an injected shell that
first waits for the plugins to arm (guests._windows_launch: `cmd.exe /c
PING.EXE -n 5 127.0.0.1 >nul & "sample"`), so the trace's root is that
shell, with its console host and the wait beside the sample.

A sample with no command line is handed to the guest's own shell instead
(`... & explorer.exe "sample"`, since 2026-11-14): the `explorer.exe` the
launch starts to do that is a launcher too, and the sample is whatever the
shell then starts from that path (trace_split, `started_for`).

One definition, read twice: `trace_split.follow_transfers` (a launcher is no
source of a control transfer until the sample takes it over) and
`behaviour.mark_launcher` (a launcher's calls are no behaviour of the
sample's). Each hands in its own view of the processes.
"""
from __future__ import annotations

import re
from typing import AbstractSet, Iterable, Mapping, Optional, Set

from ...process_tree import on_disk

# What the shell runs in itself rather than starts: for these the shell of the
# launch is the sample.
SHELL_SCRIPTS = (".bat", ".cmd")
# What Windows starts for a console program, and what hands the sample to the
# running shell (guests._EXPLORER)
CONSOLE_HOST = "C:\\Windows\\System32\\conhost.exe"
HANDOFF_IMAGE = "C:\\Windows\\explorer.exe"


def command_words(command) -> list:
    """A command line as its words, lower case, without redirections --
    `PING.EXE -n 5 127.0.0.1 >nul` is started as `PING.EXE  -n 5 127.0.0.1`."""
    return [w for w in str(command or "").lower().split() if not w.startswith((">", "<", "2>"))]


def is_handoff(module_path, words) -> bool:
    """`explorer.exe <one file>`, as the words of its command line: the shell
    asked to open the file, which the running shell does. With no file it is
    a new window, with a switch (`/e,`, `/select,`) a view: neither starts
    anything."""
    return _name(module_path) == "explorer.exe" and len(words) == 2 and not str(words[1]).startswith("/")


_WORD = re.compile(r'"[^"]*"|\S+')


def quoted_words(command) -> list:
    """A command line as its words, a quoted one whole and without its quotes."""
    return [w.strip('"') for w in _WORD.findall(str(command or ""))]


def _name(path) -> str:
    return str(path or "").replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is(process: Mapping, image: str) -> bool:
    """Whether `process` runs the Windows file `image`, in any of its spellings."""
    return on_disk(str(process.get("module_path") or "")) == on_disk(image)


def launch_seqids(processes: Iterable[Mapping], shell: Optional[str], delay: Optional[str],
                  sample_name: Optional[str], shells: Set[int], scripted: AbstractSet[int] = frozenset()) -> Set[int]:
    """Seqids of the launch's processes among `processes` (mappings with
    `seqid`, `parent_seqid`, `module_path`, `process_name`, `command_line`).

    One of `shells` -- the seqids of the processes DRAKVUF was told to start
    `shell` in -- is a launcher when it started the wait; then so are the wait
    and the shell's console host. A script the shell runs in itself (.bat,
    .cmd) is the sample in that same process, which then is not one: the
    sample by its name, or one a launch command named, for which `scripted`
    has the shells that opened a script to read it (2026-12-29).

    **By the whole path, and by the place in the launch.** The staged sample is
    the shell's child too, under the name it was submitted with, and so is
    everything a script starts: a payload called conhost.exe was the launch's
    until 2026-12-24. A path alone does not tell either, for Windows' own
    conhost.exe runs what it is given and a script waits with the same ping.
    So: the console host is there before the wait (it was in every recorded
    trace), the wait is the first one, and the hand-off is the one thing the
    shell starts after it."""
    words = command_words(delay)
    if not shell or not words:
        return set()
    processes = [p for p in processes if p.get("seqid") is not None]
    found: Set[int] = set()
    for root in processes:
        if root["seqid"] not in shells or not _is(root, shell):
            continue
        children = sorted((p for p in processes if p.get("parent_seqid") == root["seqid"]), key=lambda p: p["seqid"])
        at = next((i for i, p in enumerate(children) if _is(p, words[0])
                   and command_words(p.get("command_line"))[1:] == words[1:]), None)
        if at is None:
            continue
        found.add(children[at]["seqid"])
        found.update(p["seqid"] for p in [p for p in children[:at] if _is(p, CONSOLE_HOST)][:1])
        if root["seqid"] in scripted or str(sample_name or "").lower().endswith(SHELL_SCRIPTS):
            continue        # the shell is the sample, and all it starts from here on
        found.add(root["seqid"])
        found.update(p["seqid"] for p in children[at + 1:at + 2] if _is(p, HANDOFF_IMAGE)
                     and is_handoff(p.get("module_path"), quoted_words(p.get("command_line"))))
    return found
