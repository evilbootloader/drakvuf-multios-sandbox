"""What programs asked WMI for, from their own calls.

WMI is a service: a program asks it through COM (IWbemServices, MS-WMI), and
the query, or the method and what it is given, is in the RPC message of the
call. DRAKVUF's `RpcMessagePrinter` reads that message where it reads those for
the BITS service (bits_jobs.py), in rpcrt4's I_RpcSend and I_RpcSendReceive:

    "Method": "I_RpcSendReceive", "Arguments": ["Message=0x24ef210",
      "Interface=IWbemServices", "ProcNum=20",
      "String=0x2c0168953f0:\\"WQL\\"", "String=0x2c0168953f0:\\"SELECT * FROM Win32_BIOS\\""]

`read` makes the method's call of it, `IWbemServices_ExecQuery`, with the
method's parameters. It is the same for a script (`GetObject("winmgmts:")`),
PowerShell, wmic.exe and a program of its own: all end in these methods. What
WMI does for the program it does in its own processes: WmiPrvSE.exe starts
what Win32_Process.Create was given (trace_split, `started_for`).

An object that goes by value -- the parameters of a method, an instance to
store -- is printed as its bytes, and decoded here (MS-WMIO 2.2), as far as
its property values go. Every byte of it is the caller's.

**Who can forge it**: as with BITS. A program can send a message WMI will
refuse, and can talk to it without the two exports; `incomplete` says so where
WMI's locator was made and no request was seen (`Network` for BITS, `gaps`).
"""
import re
import struct
from typing import Dict, List, Optional, Tuple

from .bits_jobs import FUNCTIONS

PREFIX = "IWbem"
#: What makes a program one that wants to talk to WMI: CLSID_WbemLocator
LOCATOR = "4590F811-1D3A-11D0-891F-00AA004B2E24"
COMMAND = "CommandLine"

# Method number of IWbemServices -> its name and its string parameters. The
# odd ones after a method are the same with a sink for the answer: ...Async
_SERVICES: Dict[int, Tuple[str, Tuple[str, ...]]] = {
    3: ("OpenNamespace", ("Namespace",)),
    6: ("GetObject", ("ObjectPath",)),
    8: ("PutClass", ()),
    10: ("DeleteClass", ("Class",)),
    14: ("PutInstance", ()),
    16: ("DeleteInstance", ("ObjectPath",)),
    18: ("CreateInstanceEnum", ("Class",)),
    20: ("ExecQuery", ("QueryLanguage", "Query")),
    22: ("ExecNotificationQuery", ("QueryLanguage", "Query")),
    24: ("ExecMethod", ("ObjectPath", "MethodName")),
}
_NUMBERS = {2: "<h", 18: "<H", 3: "<i", 19: "<I", 20: "<q", 21: "<Q", 16: "<b", 17: "<B", 4: "<f", 5: "<d"}
_STRING, _BOOLEAN, _DATETIME, _REFERENCE = 8, 11, 101, 102
_TEXT = re.compile(rb"\x00([\x20-\x7e]{2,})\x00")
#: Of one object: Win32_Process.Create has four parameters, a class a few dozen properties
MAX_PROPERTIES = 1024


class _Bytes:
    """An object's bytes read in order; IndexError or struct.error past their end."""

    def __init__(self, data: bytes, at: int = 0):
        self.data, self.at = data, at

    def number(self, form: str) -> int:
        (value,) = struct.unpack_from(form, self.data, self.at)
        self.at += struct.calcsize(form)
        return value

    def take(self, size: int) -> bytes:
        if size < 0 or size > len(self.data) - self.at:
            raise IndexError(size)
        self.at += size
        return self.data[self.at - size:self.at]

    def sized(self) -> bytes:
        """What a length of itself and more stands before."""
        size = self.number("<I")
        return self.take(size - 4)

    def heap(self) -> bytes:
        return self.take(self.number("<I") & 0x7FFFFFFF)


def _encoded(heap: bytes, at: int) -> str:
    """An Encoded-String: 0 and bytes, or 1 and UTF-16, to a NUL."""
    if not 0 <= at < len(heap):
        raise IndexError(at)
    if heap[at] == 0:
        return heap[at + 1:heap.index(b"\0", at + 1)].decode("latin-1")
    if heap[at] != 1:
        raise ValueError(at)
    end = at + 1
    while heap[end:end + 2] not in (b"\0\0", b"\0", b""):
        end += 2
    return heap[at + 1:end].decode("utf-16-le", "replace")


def decode(data: bytes) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    """(class, [(property, value)]) of an instance: what an EncodingUnit holds,
    its signature first. Properties without a value are left out, and a value
    that is an array or an object of its own is only named as one. None for
    what is no instance, or is not whole."""
    try:
        return _instance(data)
    except (IndexError, ValueError, struct.error):
        return None


def _instance(data: bytes) -> Optional[Tuple[str, List[Tuple[str, str]]]]:
    unit = _Bytes(data)
    if unit.number("<I") != 0x12345678:
        return None
    block = _Bytes(unit.take(unit.number("<I")))
    flags = block.number("<B")
    if flags & 4:       # the server and the namespace it is from
        for _ in range(2):
            kind = block.number("<B")
            ended = b"\0\0" if kind else b"\0"
            while block.take(len(ended)) != ended:
                pass
    if not flags & 2:
        return None

    # The class of the instance: what its values are. A part goes by its own length: Windows leaves
    # room behind what a heap holds (500 bytes in the parameters of Win32_Process.Create, 2026-12-30)
    part = _Bytes(block.sized())
    part.number("<B")
    name_at, table_size = part.number("<I"), part.number("<I")
    part.sized()        # the classes it is derived from
    part.sized()        # its qualifiers
    count = part.number("<I")
    if count > MAX_PROPERTIES:
        return None
    lookup = [(part.number("<I"), part.number("<I")) for _ in range(count)]
    part.take(table_size)
    heap = part.heap()

    part = _Bytes(block.sized())
    part.number("<B")
    part.number("<I")
    table = part.take(table_size)
    part.sized()        # the instance's qualifiers, and those of its properties
    if part.number("<B") == 2:
        for _ in range(count):
            part.sized()
    values_heap = part.heap()

    found = []
    states = (count + 3) // 4       # two bits for each: no value, the class's own
    for name, info in lookup:
        kind, order, offset = struct.unpack_from("<IHI", heap, info)
        if order >= count:
            return None
        if table[order // 4] >> (order % 4 * 2) & 1:
            continue
        found.append((order, _encoded(heap, name), _value(kind, table, states + offset, values_heap)))
    return _encoded(heap, name_at), [(name, value) for _, name, value in sorted(found)]


def _value(kind: int, table: bytes, at: int, heap: bytes) -> str:
    if kind in _NUMBERS:
        return str(struct.unpack_from(_NUMBERS[kind], table, at)[0])
    if kind == _BOOLEAN:
        return str(struct.unpack_from("<H", table, at)[0] != 0)
    if kind in (_STRING, _DATETIME, _REFERENCE):
        return _encoded(heap, struct.unpack_from("<I", table, at)[0])
    return "(array)" if kind & 0x2000 else "(object)"


def class_of(path: str) -> str:
    """`Win32_Process` of `\\\\HOST\\ROOT\\cimv2:Win32_Process.Handle="4"`."""
    head = re.split(r'["\']', path, maxsplit=1)[0]
    return re.split(r"[.=@]", head.rpartition(":")[2], maxsplit=1)[0].strip()


def read(function: str, arguments: List[dict]) -> Optional[Tuple[str, List[dict]]]:
    """(name, arguments) of the WMI method a call of `function` made; None for
    any other call. `arguments` are `{name, value}`, unescaped."""
    if function not in FUNCTIONS:
        return None
    fields = {a["name"]: str(a["value"]) for a in arguments if a["name"] != "String"}
    interface, number = fields.get("Interface") or "", fields.get("ProcNum") or ""
    if not interface.startswith(PREFIX) or not (number.isascii() and number.isdigit()):
        return None
    strings = [str(a["value"]) for a in arguments if a["name"] == "String"]
    method = int(number)
    if interface == "IWbemLevel1Login":
        name, parameters = "NTLMLogin", ("NetworkResource", "PreferredLocale")
    else:
        known, later = _SERVICES.get(method), _SERVICES.get(method - 1)
        name, parameters = known or ((later[0] + "Async", later[1]) if later and method > 6 else (f"method_{method}", ()))
    parameters += ("String",) * (len(strings) - len(parameters))
    out = [{"name": n, "value": v} for n, v in zip(parameters, strings)]
    if name.startswith("ExecMethod") and strings:
        out.insert(1, {"name": "class", "value": class_of(strings[0])})
    if "Object" in fields:
        data = fields["Object"].encode("latin-1", "replace")
        instance = decode(data)
        if instance is None:
            texts = [t.decode("ascii") for t in _TEXT.findall(data)]
            out.append({"name": "ObjectText", "value": "; ".join(dict.fromkeys(texts))})
        else:
            if not name.startswith("ExecMethod"):
                out.append({"name": "class", "value": instance[0]})
            out += [{"name": n, "value": v} for n, v in instance[1]]
    if "Unread" in fields:
        out.append({"name": "Unread", "value": fields["Unread"]})
    return f"{interface}_{name}", out


def started(name: str, arguments: List[dict]) -> str:
    """The command line that a call has WMI start a process with, "" for none."""
    if not name.startswith("IWbemServices_ExecMethod"):
        return ""
    given = {a["name"].lower(): a["value"] for a in reversed(arguments)}
    if (given.get("class") or "").lower() != "win32_process" or (given.get("methodname") or "").lower() != "create":
        return ""
    return given.get(COMMAND.lower()) or ""
