#!/bin/bash
# d0_cleanup.sh (Dom0): removes what the injection tests put on Dom0, by name, and nothing else:
#     ./d0.sh script dom0/d0_cleanup.sh
set -u
W=${INJTEST_DIR:-/root/injtest}; R=${INJTEST_REPO:-/root/drakvuf-multios-sandbox}
# The directory as a plain path, with no slash at its end: with one, the test below that it is not around the
# checkout did not see that it was
while [ "${W%/}" != "$W" ]; do W=${W%/}; done
while [ "${R%/}" != "$R" ]; do R=${R%/}; done
case $W in /?*) ;; *) echo "INJTEST_DIR is no absolute path below /: nothing done"; exit 1 ;; esac
case $W in *//*|*/./*|*/../*|*/.|*/..) echo "INJTEST_DIR ($W) is no plain path: nothing done"; exit 1 ;; esac
# Only a directory the tests made: push.sh and eng_send.sh leave this file in the one they make, and in no other
[ -f "$W/.injection-tests" ] || { echo "$W is not a directory of the injection tests: nothing done"; exit 1; }
case "$R/" in "$W"/*) echo "the checkout $R is in $W: nothing done"; exit 1 ;; esac
case "$W/" in "$R"/*) echo "$W is in the checkout $R: nothing done"; exit 1 ;; esac
# What cannot be asked is not taken for "none"
running=$(pgrep -af "d0_batch.sh|gjob.py|eng_build.sh|d0_setup.sh"); [ $? -le 1 ] || { echo "pgrep failed: nothing done"; exit 1; }
if printf '%s\n' "$running" | grep -v pgrep | grep -q .; then echo "a batch, a setup or a build still runs: nothing done"; exit 1; fi
domains=$(xl list) || { echo "xl list failed: nothing done"; exit 1; }
if printf '%s\n' "$domains" | awk 'NR>1{print $1}' | grep -qE -- '-clone$'; then echo "a clone exists: nothing done"; exit 1; fi
echo "before: $(du -sh "$W" | cut -f1) in $W"
# the links into the operator's checkout first, so nothing below can follow one
[ -d "$W/repo" ] && find "$W/repo" -type l -delete
rm -rf --one-file-system "$W"
ls -d "$W" 2>&1 | head -n 1
echo "processes naming $W/: $(pgrep -af -- "$W/" | grep -vc pgrep)"
echo "clone volumes: $(lvs --noheadings -o lv_name vg-root | grep -c clone)"
echo CLEANUP-END
