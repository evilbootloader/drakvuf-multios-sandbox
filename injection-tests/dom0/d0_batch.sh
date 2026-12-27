#!/bin/bash
# d0_batch.sh NAME:OS:SAMPLE:TIMEOUT[:installed] ... (Dom0): one job after the other through the private sandboxd
# and the private engine (the installed engine with :installed), each into runs/NAME with a summary.
set -uo pipefail
W=${INJTEST_DIR:-/root/injtest}; R=${INJTEST_REPO:-/root/drakvuf-multios-sandbox}; PY=$R/.venv-sandboxd/bin/python
[ -f "$W/.injection-tests" ] || { echo "$W is not a directory of the injection tests: nothing done"; exit 1; }
exec 8> $W/batch.lock; flock -n 8 || { echo "another batch, a setup or a build runs"; exit 1; }
# The private tree is the last push.sh's, whole: d0_setup.sh takes this file away when it starts and leaves it when
# it ends in SETUP-END. Without it the jobs ran from the tree of an earlier push, or from half of one, as the new code
[ -f "$W/setup.ok" ] || { echo "the private tree is not set up (push.sh, until SETUP-END): nothing run"; exit 1; }
for job in "$@"; do
    IFS=: read -r name os sample timeout engine extra <<< "$job"
    case $name in
        ''|.*|*[!A-Za-z0-9_.-]*) echo "== $job: NAME is of letters, digits, . _ - and begins with none of the last three: not run"; continue ;;
    esac
    case $sample in ''|.*|*/*) echo "== $name: SAMPLE is the name of a file in samples/: not run"; continue ;; esac
    case $timeout in ''|*[!0-9]*) echo "== $name: TIMEOUT is a number of seconds: not run"; continue ;; esac
    # `installed` or nothing. Any other word ran the private engine under that word's name, so a control meant for
    # the installed engine was a second run of the new one
    case "${engine:-}:${extra:-}" in
        :|installed:) ;;
        *) echo "== $name: the fifth field is \`installed\` or nothing: not run"; continue ;;
    esac
    out=$W/runs/$name
    [ -e $out ] && { echo "== $name: exists, skipped"; continue; }
    [ -f "$W/samples/$sample" ] || { echo "== $name: no $sample in $W/samples: not run"; continue; }
    eng=(--drakvuf $W/eng/run/drakvuf)
    if [ "${engine:-new}" = installed ]; then
        eng=()
    elif [ ! -x $W/eng/run/drakvuf ] || [ ! -x $W/eng/run/injector ] || [ "$(tail -n 1 $W/eng/build.out 2> /dev/null)" != ENG-BUILD-END ]; then
        # The private engine is found by PATH: without it the installed one ran, and the job said "engine new"
        echo "== $name: no private engine (eng_send.sh, until eng/build.out ends in ENG-BUILD-END): not run"; continue
    elif [ ! -s $W/eng/built.sum ] || [ "$(sha256sum < $W/eng/new.tar 2> /dev/null)" != "$(cat $W/eng/built.sum)" ]; then
        echo "== $name: the private engine is not the build of the source sent last (eng_send.sh again): not run"; continue
    fi
    echo "== $name $(date -u +%T) engine ${engine:-new}"
    (cd $W/repo && timeout 1800 $PY $W/gjob.py $out $os $W/samples/$sample --timeout $timeout --keep --repo $W/repo "${eng[@]}") > $W/runs/$name.out 2>&1
    grep -E "OUTCOME|notes:|not idle|daemon is running|STOPPED|MiB free" $W/runs/$name.out | cut -c1-500
    (cd $W/repo && $PY $W/d0_sum.py $out $os) > $out/summary.txt 2>&1
    grep -E "^(followed|old report|new report|unresolved|remote_write|MARK|signature:|score|engine|incomplete|process .*SINCE)" $out/summary.txt | cut -c1-330 | head -n 40
    xl list | awk 'NR>1{print $1}' | tr '\n' ' '; echo
done
echo BATCH-END $(date -u +%T)
