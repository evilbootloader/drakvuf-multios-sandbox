#!/bin/sh
# benign.sh : ordinary work, for a control run: lists, reads its own maps, packs a file, starts a few programs
sleep 8
mkdir -p /tmp/nv
: > /tmp/nv/benign-begin
ls -la /etc > /tmp/nv-listing.txt
python3 -c "import os; print(len(os.listdir('/usr/lib')))" > /tmp/nv-count.txt 2>&1
cat /proc/self/maps > /dev/null
dd if=/dev/urandom of=/tmp/nv-data bs=1k count=10 2>/dev/null
gzip -kf /tmp/nv-data
ps aux > /tmp/nv-ps.txt
systemctl status upower.service > /tmp/nv-status.txt 2>&1
sleep 12
: > /tmp/nv/end
