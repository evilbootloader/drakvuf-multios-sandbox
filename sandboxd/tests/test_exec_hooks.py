"""What the Linux hook list has libmon print of the calls that run a program: which one, and with what words."""
from __future__ import annotations

from collections import Counter

import pytest

from sandboxd.guests import STATIC_HOOKS, TargetOs

LISTS = "execv", "execve", "execvp", "execvpe"
VARIADIC = "execl", "execle", "execlp"


def lines():
    text = STATIC_HOOKS[TargetOs.UBUNTU].read_text()
    return [line.split(",") for line in text.splitlines() if line and not line.startswith("#")]


@pytest.mark.parametrize("function", LISTS + VARIADIC)
def test_a_call_that_runs_a_program_has_its_name_and_words(function):
    [(_, _, action, *arguments)] = [fields for fields in lines() if fields[1] == function]
    named = dict(a.split(":") for a in arguments)
    program = "File" if "p" in function[4:] else "Path"         # looked for in PATH, or a path
    assert action == "log" and list(named)[0] == program and named[program] == "lpcstr"
    assert named.get("argv") == "argv" if function in LISTS else named.get("Arg0") == "lpcstr"


def test_each_function_is_hooked_once():
    assert [k for k, n in Counter((so, fn) for so, fn, *_ in lines()).items() if n > 1] == []
