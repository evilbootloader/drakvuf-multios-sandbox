#!/bin/bash
# eng_build.sh [SHA256] (Dom0): the engine of the operator's checkout with the changed files of $INJTEST_DIR/eng/new.tar over
# it, built in a private directory against the installed libvmi. NEVER installed. eng/run holds wrappers named drakvuf
# and injector for a runner's PATH. Output: eng/build.out, ending in ENG-BUILD-END or ENG-BUILD-FAILED.
set -uo pipefail
T=${INJTEST_DIR:-/root/injtest}; W=$T/eng; S=$W/src; R=${INJTEST_REPO:-/root/drakvuf-multios-sandbox}/drakvuf
[ -f "$T/.injection-tests" ] || { echo "$T is not a directory of the injection tests: nothing done"; echo ENG-BUILD-FAILED; exit 1; }
exec 9> $T/eng.lock; flock -n 9 || { echo "another build runs: nothing built"; exit 1; }
# Not under a job that runs the binaries, and none starts while this one builds
exec 8> $T/batch.lock; flock -n 8 || { echo "a batch or a setup runs: nothing built"; exit 1; }
# The archive is the one whoever started this sent, and not a second send's that came between the copy and here
if [ -n "${1:-}" ]; then
    got=$(sha256sum < $W/new.tar) && [ "${got%% *}" = "$1" ] || { echo "eng/new.tar is not the archive that was sent (another send?): nothing built"; exit 1; }
fi
# From here on the output is build.out, and this build's alone: what stands above went to whoever started it
# (eng_send.sh shows it), and left the output of a build that runs as it was
exec > $W/build.out 2>&1
mkdir -p $S $W/run $W/bin
rm -f $W/built.sum
sent=$(sha256sum < $W/new.tar) || { echo "no eng/new.tar"; echo ENG-BUILD-FAILED; exit 1; }
# The wrappers are of the build that ended last: without them a job says it has no private engine (d0_batch.sh),
# where with those of an older build it ran that one, and with none the installed engine, under the new one's name
rm -f $W/run/drakvuf $W/run/injector
before=$(sha256sum /usr/local/bin/drakvuf /usr/local/bin/injector /usr/local/lib/libvmi.so.0.0.15 | sha256sum)
git --no-optional-locks -C $R status --short > $W/operator-status.txt; git -C $R rev-parse HEAD > $W/operator-head.txt
# The engine's tracked files as the checkout has them, without its submodules' trees (libvmi is the installed one).
# By content, and with the time of this copy: a file of the last send that is put back as the checkout has it came with
# the checkout's old time, ninja saw nothing to build, and the engine kept the last send's code
(cd $R && git ls-files -z | grep -zvx -e libvmi -e xen -e volatility3 -e dwarf2json | rsync -a --no-times --checksum --from0 --files-from=- ./ $S/) || { echo "copy failed"; echo ENG-BUILD-FAILED; exit 1; }
tar -C $S -xmf $W/new.tar || { echo ENG-BUILD-FAILED; exit 1; }
tar -tf $W/new.tar | grep -v '/$' | while read -r f; do cmp -s $S/$f $R/$f && echo "UNCHANGED $f"; done
cd $S; [ -d .git ] || { git init -q .; git -c user.name=x -c user.email=x@x commit -q --allow-empty -m injtest; }
if [ ! -f build/build.ninja ]; then
    nice meson setup build --native-file llvm.ini -Dthreadsafety=true > $W/setup.log 2>&1 || { tail -n 15 $W/setup.log; echo ENG-BUILD-FAILED; exit 1; }
fi
nice ninja -k 0 -C build -j 5 > $W/ninja.log 2>&1 || { grep -E "error" $W/ninja.log | sort -u | cut -c1-320 | head -n 40; echo ENG-BUILD-FAILED; exit 1; }
grep -E "warning:" $W/ninja.log | grep -E "ptracemon|filetracer/linux|syscalls/win|memdump" | sort -u | cut -c1-240 | head -n 12
cp build/drakvuf build/injector $W/bin/ || { echo ENG-BUILD-FAILED; exit 1; }
for b in drakvuf injector; do printf '#!/bin/sh\nexec %s/bin/%s "$@"\n' $W $b > $W/run/$b; chmod 755 $W/run/$b; done
ldd $W/bin/drakvuf | grep vmi
ls -la $W/bin
[ "$before" = "$(sha256sum /usr/local/bin/drakvuf /usr/local/bin/injector /usr/local/lib/libvmi.so.0.0.15 | sha256sum)" ] \
    || { echo "THE INSTALLED ENGINE CHANGED while this ran"; echo ENG-BUILD-FAILED; exit 1; }
echo "installed engine unchanged"
# Which archive this is the build of: d0_batch.sh runs the engine only while that one is still the one there
printf '%s\n' "$sent" > $W/built.sum
echo ENG-BUILD-END
