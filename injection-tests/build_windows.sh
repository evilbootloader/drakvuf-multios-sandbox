#!/bin/bash
# build_windows.sh : mark.dll and winj.exe with mingw-w64, one copy per technique name in build/out/.
# MINGW_CC, MINGW_ROOT, ALKHASER and BENIGN_EXE come from site.conf.
set -eu
. "$(dirname "$0")/common.sh"
B=$HERE/build; O=$B/out; S=$HERE/samples
mkdir -p "$O" "$B/obj"
CC=("$MINGW_CC")
if [ -n "${MINGW_ROOT:-}" ]; then   # an unpacked mingw-w64: its own programs and libraries, nothing installed
    export PATH=$MINGW_ROOT/bin:$PATH LD_LIBRARY_PATH=$MINGW_ROOT/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
    W=$MINGW_ROOT/x86_64-w64-mingw32
    CC+=("-B$W/bin" -isystem "$W/include" "-L$W/lib")
fi
techniques=(crt apcnext apc2 ctx tpdirect hook task wx straddle khandle past stale zero none)
alk=()
if [ -n "${ALKHASER:-}" ]; then
    [ -f "$ALKHASER" ] || { echo "ALKHASER=$ALKHASER is not a file" >&2; exit 1; }
    alk=("-DALK=\"$ALKHASER\""); techniques+=(alk)
fi

cd "$B"                             # .incbin "obj/mark.dll" is relative to here
"${CC[@]}" -shared -static -O1 -Wall -o obj/mark.dll "$S/mark.c" -lkernel32 -luser32
"${CC[@]}" -static -O1 -Wall -Wno-format -mwindows "${alk[@]}" -o "$O/winj.exe" "$S/winj.c" -lkernel32 -luser32 -ladvapi32
file obj/mark.dll "$O/winj.exe" | cut -c1-140
for t in "${techniques[@]}"; do cp "$O/winj.exe" "$O/winj-$t.exe"; done
if [ -n "${BENIGN_EXE:-}" ]; then cp "$BENIGN_EXE" "$O/benign-who.exe"; fi
ls -la "$O"/*.exe | awk '{print $5, $9}'
