"""What Windows' script engines had AMSI scan: the text of what they were about to run.

wscript.exe, cscript.exe, mshta.exe, PowerShell and Office's VBA, the CLR for an
assembly that is loaded from memory, and WMI's client give it to amsi.dll's
AmsiScanBuffer, whether or not an antivirus is there to answer. hooks.txt has
that function, and DRAKVUF's `ScriptPrinter` prints the content:

    "Method": "AmsiScanBuffer", "Arguments": ["amsiContext=0x1a2b",
      "buffer=0x2c016:\\"IWshShell3.Run(\\\\\\"calc\\\\\\");\\\\n\\"", "length=0x30", "contentName=0x2c1:\\"C:\\\\\\\\a.js\\"", ...]

What the text is, is the engine's choice. PowerShell gives each block of
script as it runs it, so after what hid it was taken off. JScript and VBScript
give what the script calls and with what, a line each (`IWshShell3.Run("calc");`),
and not the file's text.

**Who can keep it out.** AMSI is code in the script's own process. A sample can
write over AmsiScanBuffer: the hook is at its first byte and stays there when
the page is written, so the text is still read, and the call returns what the
patch returns (the signature amsi_scan_refused). It can have amsi.dll not loaded at all, or tell the
engine not to ask (AmsiEnable, PowerShell's amsiInitFailed): then there is no
call, and the report says of a process with a script engine in it that nothing
was scanned (`Summary.gaps`). It can have anything else scanned besides.
"""
import re
from typing import Dict, List, Optional, Tuple

SCAN, START = "AmsiScanBuffer", "AmsiInitialize"
#: The libraries that run a script in the process that loaded them, and have it scanned
ENGINES = {"jscript.dll": "JScript", "vbscript.dll": "VBScript", "system.management.automation.dll": "PowerShell",
           "system.management.automation.ni.dll": "PowerShell"}
_RESULTS = {0: "AMSI_RESULT_CLEAN", 1: "AMSI_RESULT_NOT_DETECTED"}
_NO_TEXT = re.compile(r"[\x00-\x08\x0e-\x1f]")


def _number(text) -> Optional[int]:
    try:
        return int(str(text), 0)
    except ValueError:
        return None


def engine(app: str) -> str:
    """AmsiInitialize's appName without what follows it: PowerShell gives its path and version, too."""
    return re.split(r"[_ ]", app, maxsplit=1)[0] if app.lower().startswith("powershell") else app


def read(function: str, arguments: List[dict], engines: Dict[str, str]) -> Optional[List[dict]]:
    """The arguments of a scan by capemon's names, `Script` where the content is
    text and `Buffer` where it is not, `Engine`, and `Unread`: how many
    of its bytes are not in the trace. None for any other call. `engines`: the
    process's AMSI contexts by what AmsiInitialize was told, which is kept here."""
    if function not in (SCAN, START):
        return None
    given = {a["name"]: a["value"] for a in arguments}
    if function == START:
        if given.get("amsiContext"):
            engines[str(given["amsiContext"])] = engine(str(given.get("appName") or ""))
        return None
    text, length = given.get("buffer"), (_number(given.get("length")) or 0) & 0xFFFFFFFF
    out = []
    if engines.get(str(given.get("amsiContext"))):
        out.append({"name": "Engine", "value": engines[str(given["amsiContext"])]})
    # A NULL is printed as an empty string's address
    out.append({"name": "ContentName", "value": given.get("contentName") or ""})
    there = isinstance(text, str) and not re.fullmatch(r"0x[0-9a-f]+", text)
    if there and _NO_TEXT.search(text[:512]):
        out.append({"name": "Buffer", "value": text})
        missing = length - len(text)
    elif there:
        out.append({"name": "Script", "value": text})
        # UTF-16, or one byte a character. A NUL at the end and a byte order mark are left out
        characters = len(text.encode("utf-16-le", "surrogatepass"))
        missing = length - characters if length > len(text) * 3 // 2 else length - len(text)
        missing = missing if missing > 4 else 0
    else:
        out.append({"name": "Buffer", "value": text})
        missing = length
    out.append({"name": "Length", "value": str(length)})
    result = _number(given.get("result"))
    if result is not None:
        out.append({"name": "Result", "value": _RESULTS.get(result) or ("AMSI_RESULT_DETECTED" if result >= 32768 else str(result))})
    if missing > 0:
        out.append({"name": "Unread", "value": str(missing)})
    return out


def scanned(call: dict) -> Tuple[str, str, str]:
    """(engine, content's name, text) of a scan; text "" where it was none."""
    given = {a["name"]: str(a["value"]) for a in call.get("arguments") or ()}
    return given.get("Engine", ""), given.get("ContentName", ""), given.get("Script", "")
