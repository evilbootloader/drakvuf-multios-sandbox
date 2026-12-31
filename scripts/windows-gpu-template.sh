#!/bin/bash
# Build the Windows template of the analyses that ask for the display card.
#
#   scripts/windows-gpu-template.sh FUNCTION@SLOT...       `make setup_hooks_windows_gpu`
#
# windows_gpu_sandbox, beside windows_sandbox and from the same golden image: its config is that
# one's plus an IOMMU. It is saved WITHOUT the card, because a domain that has one cannot be saved;
# sandboxd gives it to each clone (sandboxd/passthrough.py). The card is in the machine during the
# first boot only, for Windows to learn two things it remembers:
#
#   - to show the card's desktop on the emulated display too, which is what Dom0's screenshots and
#     the live console read (misc/xen-vms/windows-display-mirror.ps1);
#   - what to call the emulated display (misc/xen-vms/windows-display-name.ps1), which it reads
#     when the display starts, hence the second boot.
#
# What Windows does when it is left alone is turned off too (misc/xen-vms/windows-no-idle.ps1): it
# waits 20 minutes to be saved, and was saved with its screen off and in the middle of maintenance.
#
# GPU_VIDEO=0 leaves the emulated display out: no QEMU display adapter for a sample to find, and no
# screenshots or console either.
#
# docs/architecture/gpu-passthrough.md has the measurements behind each step.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VG=vg-root
TEMPLATE=windows_gpu_sandbox
DOMAIN=windows_analysis_gpu_sandbox
# Where make writes them, and where it did until 2026-12-31 (template_config in sandboxd/resources.py)
BASE=$ROOT/state/xen-vms/windows_sandbox.cfg
[ -f "$BASE" ] || BASE=$ROOT/misc/xen-vms/windows_sandbox.cfg
CONFIG=$ROOT/state/xen-vms/$TEMPLATE.cfg
PROFILE=$ROOT/profiles/windows.json
ENV_FILE=/etc/sandboxd/sandboxd.env
VIDEO=${GPU_VIDEO:-1}
SYSTEM32='C:\Windows\System32'
STAGED='C:\Users\Public'
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

die() { echo "windows-gpu-template: $*" >&2; exit 1; }

[ $# -gt 0 ] || die "no card: set GPU_PCI in Makefile.local, e.g. 01:00.0@4 01:00.1@5"
SETTING=$(IFS=,; echo "$*")
[ -f "$BASE" ] || die "$BASE is missing: make setup_hooks_windows first"
xl domid windows_analysis >/dev/null 2>&1 && die "the golden VM is running: shut it down first"
xl domid "$DOMAIN" >/dev/null 2>&1 && die "$DOMAIN is running"
[ ! -e "/dev/$VG/$TEMPLATE" ] || die "/dev/$VG/$TEMPLATE exists: lvremove it to build the template again"

# attach: reset the card and give it to the domain. return: wait for it and reset it.
card() {
    (cd "$ROOT" && python3 - "$1" "$SETTING" "${DOMID:-0}" <<'EOF'
import sys
from sandboxd.passthrough import Passthrough, PassthroughError, parse
from sandboxd.runner import Runner
device = Passthrough(parse(sys.argv[2]))
try:
    if sys.argv[1] == "attach":
        device.attach(Runner(), int(sys.argv[3]))
    else:
        device.give_back(Runner())
except PassthroughError as exc:
    sys.exit(f"windows-gpu-template: {exc}")
EOF
    )
}

# The one process of that name, or nothing: while Windows boots there is no list to read
pid_of() {
    { vmi-process-list -d "$DOMID" -j "$PROFILE" 2>/dev/null || true; } \
        | sed -nE "s/^\[ *([0-9]+)\] *$1 .*/\1/p" | awk '{ p = $1 } END { if (NR == 1) print p }'
}

# Boot, and wait for the desktop. With an IOMMU and no device the guest runs with its memory
# uncached until something has Xen recompute it: scripts/xen-memory-types.py.
boot() {
    xl create "$CONFIG"
    DOMID=$(xl domid "$DOMAIN")
    EXPLORER=
    for _ in $(seq 60); do
        sleep 5
        python3 "$ROOT/scripts/xen-memory-types.py" "$DOMID"
        EXPLORER=$(pid_of 'explorer\.exe')
        [ -z "$EXPLORER" ] || break
    done
    [ -n "$EXPLORER" ] || die "no explorer.exe after 5 minutes: is the analysis user logged on automatically?"
    SERVICES=$(pid_of 'services\.exe')
    [ -n "$SERVICES" ] || die "no services.exe in the process list"
    # The desktop is there before the logon has finished
    sleep 60
}

inject() {
    injector -r "$PROFILE" -d "$DOMID" --timeout 60 "$@" >"$WORK/injector.log" 2>&1
}

must_inject() { inject "$@" || { cat "$WORK/injector.log" >&2; die "injector failed: $*"; }; }

# guest_script NAME ANCHOR METHOD: run misc/xen-vms/NAME.ps1 and wait for its verdict
guest_script() {
    local run="-NoProfile -ExecutionPolicy Bypass -File $STAGED\\$1.ps1 -Out $STAGED\\$1.txt"
    must_inject -i "$EXPLORER" -m writefile -B "$ROOT/misc/xen-vms/$1.ps1" -e "$STAGED\\$1.ps1"
    if [ "$3" = createproc ]; then
        must_inject -i "$2" -m createproc -e "$SYSTEM32\\WindowsPowerShell\\v1.0\\powershell.exe $run"
    else
        must_inject -i "$2" -m shellexec -e "$SYSTEM32\\WindowsPowerShell\\v1.0\\powershell.exe" -f "-WindowStyle Hidden $run"
    fi
    rm -f "$WORK/result"
    for _ in $(seq 20); do
        sleep 3
        inject -i "$EXPLORER" -m readfile -e "$STAGED\\$1.txt" -B "$WORK/result" || true
        if grep -qE '^(OK|FAILED)' "$WORK/result" 2>/dev/null; then break; fi
    done
    [ -s "$WORK/result" ] || die "$1.ps1 wrote no result"
    tr -d '\r' < "$WORK/result" | sed "s/^/  /"
    grep -q '^OK' "$WORK/result" || die "$1.ps1 failed"
}

set_env() {
    [ -f "$ENV_FILE" ] || die "$ENV_FILE is missing: make sandboxd first"
    sed -i "/^$1=/d" "$ENV_FILE"
    echo "$1=$2" >> "$ENV_FILE"
}

card return     # before anything is made: is it there, and can it be reset?
lvcreate -s -kn -n "$TEMPLATE" "$VG/windows"
{
    sed -E -e "s/^name *=.*/name = '$DOMAIN'/" -e "s#/dev/$VG/windows_sandbox\b#/dev/$VG/$TEMPLATE#" \
        -e '/^(passthrough|mmio_hole|vga|videoram|vnc|vnclisten|device_model_args) *=/d' "$BASE"
    echo 'passthrough = "enabled"'
    # Room below 4 GiB for the card's memory: it is not there when the firmware lays it out
    echo 'mmio_hole = 2048'
    if [ "$VIDEO" = 0 ]; then
        echo "vga = 'none'"
        # In its slot of the golden image. Without a VGA it moves to another, where Windows
        # installs it again under a name the network step does not know.
        echo "device_model_args = [ '-global', 'e1000.addr=03.0' ]"
    else
        printf '%s\n' "vga = 'stdvga'" "videoram = 16" "vnc = 1" "vnclisten = '127.0.0.1'"
    fi
} > "$CONFIG"

boot
if [ "$VIDEO" != 0 ]; then
    echo "Desktop reached. Giving the template the card, to mirror it."
    card attach
    sleep 20
    guest_script windows-display-mirror "$EXPLORER" shellexec
fi
echo "Naming Windows' own display after the card."
guest_script windows-display-name "$SERVICES" createproc
guest_script windows-no-idle "$SERVICES" createproc
# One command, so nothing of this stays in the image
must_inject -i "$SERVICES" -m createproc -e "$SYSTEM32\\cmd.exe /c del /f /q $STAGED\\windows-*.* & $SYSTEM32\\shutdown.exe /s /t 0 /f"
for _ in $(seq 180); do
    xl domid "$DOMAIN" >/dev/null 2>&1 || break
    sleep 1
done
! xl domid "$DOMAIN" >/dev/null 2>&1 || die "the guest did not shut down in 3 minutes"
card return

boot
set_env SANDBOXD_INJECTION_PID_WINDOWS_GPU "$EXPLORER"
set_env SANDBOXD_INJECTION_PID_WINDOWS_GPU_NETCFG "$SERVICES"
set_env SANDBOXD_PASSTHROUGH_WINDOWS "$SETTING"
echo "$DOMAIN is at its desktop, explorer.exe $EXPLORER and services.exe $SERVICES recorded in $ENV_FILE."
echo "Leave it running for AT LEAST 20 MINUTES and do not restart it."
[ "$VIDEO" = 0 ] || echo "Then look at its screen over VNC: every clone starts with what it shows."
echo "If that is the desktop, save it by hand:"
echo "  xl save $DOMAIN $ROOT/state/$TEMPLATE.bak $CONFIG"
echo "  cp $CONFIG $ROOT/state/"
