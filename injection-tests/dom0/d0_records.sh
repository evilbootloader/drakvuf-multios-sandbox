#!/bin/bash
# d0_records.sh [LINUX-PREFIX WINDOWS-PREFIX] (Dom0, in the tests' directory): one record of each field the engine
# of 2026-12-27 added, from a batch's traces (l4 and w4 unless told), cut to width.
L=${1:-l4}; V=${2:-w4}
c() { cut -c1-${1:-420}; }
echo "## hostname"; hostname
echo "## ptracemon, a thread that is not the first ($L-tid)"
zcat runs/$L-tid/kept/trace.log.gz | grep '"ptracemon"' | grep PTRACE_SETREGS | head -n 1 | c
echo "## ptracemon through int 0x80 ($L-compat)"
zcat runs/$L-compat/kept/trace.log.gz | grep '"ptracemon"' | grep PTRACE_POKEUSER | head -n 1 | c
echo "## procmon, exec by a thread that is not the first ($L-tid)"
zcat runs/$L-tid/kept/trace.log.gz | grep '"procmon"' | grep CallerTID | head -n 1 | c 520
echo "## filetracer mmap of the library ($L-preload)"
zcat runs/$L-preload/kept/trace.log.gz | grep '"filetracer"' | grep '"Syscall":"mmap' | grep libnv | head -n 1 | c
m() { sed 's/"EventUID".*"TargetPID"/… "TargetPID"/' | cut -c1-520; }
echo "## syscall with TargetPID and TargetTID ($V-apcnext): the sample's, on a handle from NtGetNextThread"
zcat runs/$V-apcnext/kept/trace.log.gz | grep '"syscall"' | grep '"Method":"NtQueueApcThread"' | grep 'winj-apcnext' | grep '"TargetPID":4816' | head -n 1 | m
echo "## how many of the sample's NtQueueApcThread records name explorer (4816)"
zcat runs/$V-apcnext/kept/trace.log.gz | grep '"syscall"' | grep '"Method":"NtQueueApcThread"' | grep 'winj-apcnext' | grep -c '"TargetPID":4816'
echo "## syscall with TargetExecutable ($V-wx): the sample's writes into explorer"
zcat runs/$V-wx/kept/trace.log.gz 2>/dev/null | grep '"syscall"' | grep '"Method":"NtWriteVirtualMemory"' | grep 'winj-wx' | grep '"TargetPID":4816' | m
echo "## memdump heuristic with TargetPID ($V-crt)"
zcat runs/$V-crt/kept/trace.log.gz | grep '"memdump"' | grep 'CreateRemoteThread heuristic' | grep '"TargetPID":4816' | head -n 1 | c 520
echo RECORDS-END
