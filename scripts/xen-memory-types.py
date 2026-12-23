#!/usr/bin/env python3
"""Make Xen work out a guest's memory types again.

    scripts/xen-memory-types.py DOMID

A guest whose config has `passthrough = "enabled"` and no device yet runs with
all its memory uncached, and is unusable: 259 s to a Windows desktop instead of
32 s, and a restored clone that answers nothing for minutes (Dom0 2026-12-23).

Since Xen 4.21, memory_type_changed() (xen/arch/x86/hvm/mtrr.c) does nothing for
a domain that owns no device, while epte_get_entry_emt() still follows the
guest's MTRRs for any domain with an IOMMU. Pages mapped before the MTRRs are on
stay uncached, and nothing recomputes them. Both a cold boot and `xl restore`
map memory first.

The one call a tool can make that recomputes them is pinning a range's type, so
this pins one page of ordinary RAM (1 MiB) as write-back, which it already is.
Harmless on a guest that did not need it, and to repeat. Dom0, as root, once the
firmware has run or after `xl restore -p`.

Standard library only: sandboxd runs this per clone and the Makefile runs it
while it builds a template.
"""

import ctypes
import os
import sys

GFN = 0x100          # 1 MiB, RAM in every HVM guest
WRITE_BACK = 6       # XEN_DOMCTL_MEM_CACHEATTR_WB


def main(argv: list[str]) -> int:
    if len(argv) != 2 or not argv[1].isdigit() or int(argv[1]) == 0:
        print(__doc__, file=sys.stderr)
        return 2
    lib = ctypes.CDLL("libxendevicemodel.so.1", use_errno=True)
    lib.xendevicemodel_open.restype = ctypes.c_void_p
    lib.xendevicemodel_open.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    lib.xendevicemodel_pin_memory_cacheattr.argtypes = [
        ctypes.c_void_p, ctypes.c_uint16, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_uint32]
    lib.xendevicemodel_close.argtypes = [ctypes.c_void_p]

    handle = lib.xendevicemodel_open(None, 0)
    if not handle:
        print(f"xendevicemodel_open: {os.strerror(ctypes.get_errno())}", file=sys.stderr)
        return 1
    rc = lib.xendevicemodel_pin_memory_cacheattr(handle, int(argv[1]), GFN, GFN, WRITE_BACK)
    error = ctypes.get_errno()
    lib.xendevicemodel_close(handle)
    if rc:
        print(f"pin_memory_cacheattr on domain {argv[1]}: {os.strerror(error)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
