# This project's own capa rules

`cape_plugin/capa_integration.py` loads these files together with the pinned
`sandboxd/data/capa-rules` (mandiant's, a submodule, in which nothing is
changed). **A rule here with the name of a rule there is loaded instead of it.**
A rule with a name of its own is loaded as well.

They are for a trace: capa runs here over the calls DRAKVUF recorded and never
over a file, so their static scope is `unsupported`, and what they compare is
what a trace has:

- the scope `call` is one record. A rule that wants two calls, or two different
  ones, needs `span of calls` (20 records in one thread) or `thread`. One call of
  a program is one to three records (the API, the system call under it, and what
  procmon, filetracer or regmon say of it), so 20 records are about eight calls;
  between CreateProcess and what is done to the new process there are a hundred.
- a rule of scope `thread` does not see what a `span of calls` in it matched.
- `number` is the whole value of an argument, whichever argument it is. A flag in
  a sum of flags cannot be asked for, only each sum.
- `string` is the whole text; a pattern `/…/i` finds a part of it. A name is
  there as the program gave it and, in the record of the kernel's side, as the
  kernel took it. A class or an interface (a GUID) is there as text in quotes.
- there are no `bytes`, `operand`, `mnemonic` or `characteristic`.
- the handle of the own process is `0xFFFFFFFFFFFFFFFF`, in a 32-bit process
  `0xFFFFFFFF`. Two calls cannot be asked for the same handle.

A rule that needs that is not corrected here but said by a signature. The pinned
"clear file content" wants SetEndOfFile with no SetFilePointer near it, whatever
the handle and the offset, so one more call keeps it out of the report. It is
left as it is; what empties a file is in the signature `clears_file_content`
(`cape-community/modules/signatures/windows/`), by the file and the size.

## After an update of the pinned rules

The first line of each file has the sha256 of the pinned rule it was made from.
`test_capa_local_rules.py` fails when that one has changed or is gone: read what
it says now. If it has become right, remove the file here; otherwise correct the
one here and put the new hash in.

## Adding one

Copy the pinned rule to the same path here, put the first line in front, say
what was wrong with it, and add it to both tables of `test_capa_local_rules.py`:
the calls it is about, as the engine prints them, and those of an ordinary
program that comes near.

An API that a rule names is seen only when `sandboxd/data/hooks.txt` has it or
when it is a system call. `scripts/gen-hook-lists*.py` read one directory of
rules, the pinned one: a hook that only a rule here needs goes by hand above the
generated block.
