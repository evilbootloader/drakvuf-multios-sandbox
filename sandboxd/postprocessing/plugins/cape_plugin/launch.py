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
from typing import Iterable, Mapping, Optional, Set

from ...process_tree import on_disk

# What the shell runs in itself rather than starts: for these the shell of the
# launch is the sample.
SHELL_SCRIPTS = (".bat", ".cmd")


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


def launch_seqids(processes: Iterable[Mapping], shell: Optional[str], delay: Optional[str],
                  sample_name: Optional[str], shells: Set[int]) -> Set[int]:
    """Seqids of the launch's processes among `processes` (mappings with
    `seqid`, `parent_seqid`, `module_path`, `process_name`, `command_line`).

    One of `shells` -- the seqids of the processes DRAKVUF was told to start
    `shell` in -- is a launcher when it started the wait; then so are the wait
    and the shell's console host. A script the shell runs in itself (.bat,
    .cmd) is the sample in that same process, which then is not one."""
    words = command_words(delay)
    if not shell or not words:
        return set()
    processes = [p for p in processes if p.get("seqid") is not None]
    found: Set[int] = set()
    for root in processes:
        if root["seqid"] not in shells or on_disk(str(root.get("module_path") or "")) != on_disk(shell):
            continue
        children = [p for p in processes if p.get("parent_seqid") == root["seqid"]]
        waits = [p for p in children
                 if command_words(p.get("command_line"))[1:] == words[1:]
                 and _name(p.get("module_path")) == _name(words[0])]
        if not waits:
            continue
        found.update(p["seqid"] for p in waits)
        found.update(p["seqid"] for p in children
                     if str(p.get("process_name") or "").lower() == "conhost.exe")
        found.update(p["seqid"] for p in children
                     if is_handoff(p.get("module_path"), quoted_words(p.get("command_line"))))
        if not str(sample_name or "").lower().endswith(SHELL_SCRIPTS):
            found.add(root["seqid"])
    return found
