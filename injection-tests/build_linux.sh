#!/bin/bash
# build_linux.sh : linj, static, from akamai/Linux-Process-Injection's sources as they are, one copy per
# technique name in build/out/, and the control beside them. akamai's tree is fetched at a pinned commit into
# build/akamai (Apache-2.0; not tracked here): the tests ran against that commit on 2026-12-27.
set -eu
. "$(dirname "$0")/common.sh"
AKAMAI_URL=${AKAMAI_URL:-https://github.com/akamai/Linux-Process-Injection.git}
AKAMAI_REV=${AKAMAI_REV:-f5f7572d6f04fc329a04b77416b0f86522853d55}
B=$HERE/build; A=$B/akamai; O=$B/out; S=$HERE/samples
mkdir -p "$O" "$B/obj"
[ -d "$A/.git" ] || git clone -q "$AKAMAI_URL" "$A"
[ "$(git_ -C "$A" rev-parse HEAD)" = "$AKAMAI_REV" ] || git_ -C "$A" checkout -q --detach "$AKAMAI_REV"
[ -z "$(git_ -C "$A" status --porcelain)" ] || { echo "build/akamai has local changes: the examples are built as they are" >&2; exit 1; }
git_ -C "$A" log --oneline -1

cd "$B"                             # .incbin and -I are relative to here
gcc -O1 -fPIC -shared -nostdlib -o obj/libnv.so "$S/libnv.c"
printf '.section .rodata\n.globl libnv_start\n.globl libnv_end\nlibnv_start:\n.incbin "obj/libnv.so"\nlibnv_end:\n' > obj/libnv.S
E=(-Wall -Wno-unused-variable -O1)
objs=()
for pair in "procfs_write_ptrace_setregs:setregs" "ptrace_write_proc_writev_overwrite_stack:stack" \
            "procfs_write_procfs_overwrite_rip:procfs" "ptrace_write_proc_writev_overwrite_got:got"; do
    src=${pair%%:*}; name=${pair##*:}
    # their file as it is; only the names that would collide between four programs in one
    gcc "${E[@]}" -Dmain="ex_$name" -DSHELLCODE="SHELLCODE_$name" -c "$A/examples/$src.c" -o "obj/ex_$name.o"
    objs+=("obj/ex_$name.o")
done
for f in "$A"/src/*.c; do
    o=obj/akamai-$(basename "$f" .c).o
    gcc "${E[@]}" -c "$f" -o "$o"
    objs+=("$o")
done
gcc "${E[@]}" -I"$B" -static -o "$O/linj" "$S/linj.c" obj/libnv.S "${objs[@]}"
file "$O/linj" | cut -c1-150
for t in setregs stack procfs got tid poke compat high fd0 opath preload denied; do cp "$O/linj" "$O/linj-$t"; done
cp "$S/benign.sh" "$O/benign.sh"
ls -la "$O" | awk 'NR>1 {print $5, $9}'
