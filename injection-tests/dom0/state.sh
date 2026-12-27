#!/bin/bash
# state.sh : read-only look at Dom0 before and after a batch. Prints no secret: env files by ^NAME= only.
R=${INJTEST_REPO:-/root/drakvuf-multios-sandbox}
echo "== date"; date -u +%FT%TZ; uptime -s
echo "== who"; who
echo "== xl list"; xl list
echo "== xl info"; xl info | grep -E '^(xen_version|free_memory|total_memory|xen_commandline|cc_compile_date)'
echo "== sandboxd"; pgrep -af 'sandboxd' | cut -c1-200 | grep . || echo "no sandboxd process"
echo "== drakvuf procs"; pgrep -af '^/usr/local/bin/drakvuf|drakvuf ' | cut -c1-160 | grep . || echo none
echo "== repo"; git -C $R log --oneline -1; git --no-optional-locks -C $R status --short | head -30
echo "== submodules"; git -C $R submodule status | cut -c1-120
echo "== drakvuf tree"; git -C $R/drakvuf log --oneline -1; git --no-optional-locks -C $R/drakvuf status --short | head -20
echo "== cape-community"; git -C $R/sandboxd/data/cape-community log --oneline -1; git --no-optional-locks -C $R/sandboxd/data/cape-community status --short | head
echo "== installed"; ls -l --time-style=full-iso /usr/local/bin/drakvuf /usr/local/bin/injector /usr/local/lib/libvmi.so* 2>/dev/null; sha256sum /usr/local/bin/drakvuf /usr/local/bin/injector
echo "== states"; ls -l --time-style=full-iso $R/state/ 2>/dev/null
echo "== lvs"; lvs --noheadings -o lv_name,lv_size,data_percent,origin vg-root 2>/dev/null | head -40
echo "== env names"; grep -oE '^[A-Z_]+=' /etc/sandboxd/sandboxd.env | grep -vE 'TOKEN|SECRET|PASS|KEY|CRED|AUTH' | tr '\n' ' '; echo
echo "== scratch dirs"; ls -d /root/*/ 2>/dev/null | tr '\n' ' '; echo
echo "== disk"; df -h / /root 2>/dev/null | tail -2
echo "== python"; $R/.venv-sandboxd/bin/python -V
echo STATE-END
