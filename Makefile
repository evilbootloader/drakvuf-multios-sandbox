SHELL	:= /bin/bash
.ONESHELL:

# Host-specific values -- the analysis user and its password, the operator's
# SSH key, the addresses -- belong in an UNTRACKED `Makefile.local` beside
# this file (2026-11-03). It is read first, and every default below yields to
# it (`?=`). Until then Dom0 carried its own values as a local commit on this
# file, which blocked every `git pull --ff-only` and put a password and a key
# into a tracked file; `scripts/check-secrets.sh` does not read a Makefile.
-include Makefile.local

VM      ?= platform
CFG     ?= misc/xen-vms/platform.cfg
# The platform's address has no default, on purpose. Until 2026-12-31 it was the lab's own platform's, and a target
# that somebody ran on another host wrote to that one. What needs it takes PLATFORM_ADDRESS or VMIP: without VMADDR
# both end make while it reads the recipe, before its first command runs.
VMADDR	?=
PLATFORM_ADDRESS = $(or $(strip $(VMADDR)),$(error VMADDR is not set, the address of this host's own platform. Put it in Makefile.local, like this: VMADDR := 192.0.2.10/24))
VMIP = $(firstword $(subst /, ,$(PLATFORM_ADDRESS)))
VMROUTE	?= 192.168.1.1
RSA_KEY	?=
SANDBOX_WEB ?= sandbox.evilbootloader.com
# This host's name as a worker of the platform: web_sandbox enrols it, sandboxd gives it a new token and writes both into
# sandboxd.env. Two hosts of one platform need two names, because the new token shuts out whoever had the old one.
WORKER_ID ?= dom0-1
ifneq ($(words $(WORKER_ID)),1)
$(error WORKER_ID must be one word, not '$(WORKER_ID)')
endif
GARAGE_V ?= v2.4.1
# Garage publishes no checksum file (migrate-object-store-to-garage.md probed
# for one on 2026-10-02). This is the sha256 of the v2.4.1 musl binary as
# downloaded on 2026-10-02 and again on 2026-11-03, on two machines, and it is
# what the platform runs. Bumping GARAGE_V means downloading, hashing and
# recording the new one here first; until 2026-11-03 the hash was only printed
# (review M-1).
GARAGE_SHA256 ?= ae49f8de4aaee6b5ca305f7cbdccc8cd8a29b2804aac074649f18bfb83d0a2b6
S3_QUOTA ?= 400
S3_RETENTION ?= 30
SANDBOXDIP ?= 192.168.1.6
ANALYSIS_VM_PASS ?= malware
ANALYSIS_VM_USER ?= user
REPO_ROOT := $(shell pwd)
# The display card a Windows analysis can ask for: the PCI functions Dom0's drivers must
# leave alone, each with the slot it has in the guest. In Makefile.local, for the GTX 970
# and its HDMI audio:  GPU_PCI := 01:00.0@4 01:00.1@5
# Empty: this host offers none. docs/runbooks/19-gpu-passthrough.md
GPU_PCI ?=
# 1: the card's desktop is mirrored on an emulated display, which the screenshots and the
# live console read. 0: no emulated display for a sample to find, and neither of those.
GPU_VIDEO ?= 1
GPU_NONE :=
GPU_SPACE := $(GPU_NONE) $(GPU_NONE)
GPU_COMMA := ,
# (01:00.0)(01:00.1), 01:00.0@4,01:00.1@5 and '01:00.0@4', '01:00.1@5'
GPU_HIDE := $(subst $(GPU_SPACE),,$(foreach f,$(GPU_PCI),($(firstword $(subst @, ,$(f))))))
GPU_SETTING := $(subst $(GPU_SPACE),$(GPU_COMMA),$(strip $(GPU_PCI)))
GPU_XL := $(subst $(GPU_SPACE),$(GPU_COMMA) ,$(foreach f,$(GPU_PCI),'$(f)'))
# /etc/default/grub.d/xen.cfg, from its template
XEN_GRUB = sed -e 's|@XEN_CMDLINE@|$(XEN_CMDLINE)|' -e 's|@DOM0_PCI_HIDE@|$(if $(GPU_PCI), xen-pciback.hide=$(GPU_HIDE))|' $(REPO_ROOT)/automation/xen-grub.cfg
# 1: Xen compensates the guests' RDTSC for the time DRAKVUF's traps take. 0, in Makefile.local:
# it does not, and a sample that times itself sees them. README.md, "Before the first start"
RDTSC_POC ?= 1
ifneq ($(filter-out 0 1,$(RDTSC_POC))$(words $(RDTSC_POC)),1)
$(error RDTSC_POC must be 0 or 1, not '$(RDTSC_POC)')
endif
# --- The host's size: README.md, "The host's size". Another one goes into Makefile.local, never into a tracked file ---
# Dom0's MiB and CPUs, on Xen's boot line: from `make xen` and a reboot on
DOM0_MIB       ?= 8192
DOM0_VCPUS     ?= 8
# The platform's. Empty: what CFG says, 4096 MiB (the owner's decision) and 4
PLATFORM_MIB   ?=
PLATFORM_VCPUS ?=
# The Ubuntu and the Windows guest's, of the golden one and of the template of its clones alike
GUEST_MIB      ?= 8192
GUEST_VCPUS    ?= 4
# Seconds that a job's injections have before its sample starts. Empty: 60, sandboxd/config.py, which is the least
INJECTION_HEADROOM ?=
SIZES := DOM0_MIB DOM0_VCPUS PLATFORM_MIB PLATFORM_VCPUS GUEST_MIB GUEST_VCPUS INJECTION_HEADROOM
# One number each, without the blanks that stand before a comment
$(foreach s,$(SIZES),$(eval override $(s) := $$(strip $$($(s)))))
WITHOUT_DIGITS = $(subst 0,,$(subst 1,,$(subst 2,,$(subst 3,,$(subst 4,,$(subst 5,,$(subst 6,,$(subst 7,,$(subst 8,,$(subst 9,,$(1)))))))))))
MAY_BE_EMPTY := PLATFORM_MIB PLATFORM_VCPUS INJECTION_HEADROOM
$(foreach s,$(SIZES),$(if $(or $(call WITHOUT_DIGITS,$($(s))),$(filter 0%,$($(s))),$(if $($(s)),,$(filter-out $(MAY_BE_EMPTY),$(s)))),$(error $(s) must be a number above 0, not '$($(s))')))
# sandboxd does not start with less than 60, and `make sandboxd` has changed the worker's token by then
TOO_SHORT := 1 2 3 4 5 6 7 8 9 $(foreach t,1 2 3 4 5,$(addprefix $(t),0 1 2 3 4 5 6 7 8 9))
$(if $(filter $(TOO_SHORT),$(INJECTION_HEADROOM)),$(error INJECTION_HEADROOM must be at least 60 seconds, not '$(INJECTION_HEADROOM)'))
HOST_SIZE := python3 $(REPO_ROOT)/scripts/host-size.py
# The configs that make writes, with this host's sizes and its guests' identity: git ignores them. misc/xen-vms/ has git's
# plain ones, and those of a host that was set up before 2026-12-31, which count until there is one here
# (template_config in sandboxd/resources.py)
XEN_VMS := $(REPO_ROOT)/state/xen-vms
GOLDEN = $(or $(wildcard $(XEN_VMS)/$(1).cfg),$(REPO_ROOT)/misc/xen-vms/$(1).cfg)
# A golden guest made here follows a size that was changed since, because it and its template have to agree
GOLDEN_SIZE = $(if $(wildcard $(XEN_VMS)/$(1).cfg),$(HOST_SIZE) resize $(XEN_VMS)/$(1).cfg $(XEN_VMS)/$(1).cfg memory=$(GUEST_MIB) vcpus=$(GUEST_VCPUS) || exit 1; )
# The platform's config: CFG itself, or a copy of it with the size set above
PLATFORM_CFG := $(if $(PLATFORM_MIB)$(PLATFORM_VCPUS),$(XEN_VMS)/$(notdir $(CFG)),$(CFG))
PLATFORM_SIZE := $(if $(PLATFORM_MIB)$(PLATFORM_VCPUS),$(HOST_SIZE) resize $(CFG) $(PLATFORM_CFG)$(if $(PLATFORM_MIB), memory=$(PLATFORM_MIB))$(if $(PLATFORM_VCPUS), vcpus=$(PLATFORM_VCPUS)) || exit 1; )
# The MiB that clones may have, SANDBOXD_TOTAL_MIB. Fails, and says why, where no guest fits
CLONE_MIB = $(HOST_SIZE) room $(PLATFORM_CFG) $(VM) $(GUEST_MIB)
HEADROOM_SETTING := $(if $(INJECTION_HEADROOM), -e 's|^.SANDBOXD_INJECTION_HEADROOM=.*|SANDBOXD_INJECTION_HEADROOM=$(INJECTION_HEADROOM)|')
# Xen boot line, see docs/CURRENT-STATE.md §1.2
XEN_CMDLINE := dom0_mem=$(DOM0_MIB)M,max:$(DOM0_MIB)M dom0_max_vcpus=$(DOM0_VCPUS) dom0_vcpus_pin=1 force-ept=1 ept=ad=0 hap_1gb=0 hap_2mb=0 altp2m=1 hpet=legacy-replacement smt=0 sched=credit$(if $(filter 1,$(RDTSC_POC)), rdtsc-poc=1)
# Parallel vm_event processing deadlocks dom0 without it:
# https://lists.xenproject.org/archives/html/xen-devel/2026-10/msg01125.html
XEN_PATCH := $(REPO_ROOT)/automation/xen-altp2m-pause-vcpu.patch
# RDTSC compensation for the analysis guests (rdtsc-poc=1 above, and the 'd' key
# xen-rdtsc-poc.service presses at boot): docs/architecture/rdtsc-poc.md
XEN_RDTSC_PATCH := $(REPO_ROOT)/automation/xen-rdtsc-poc.patch
# SMBIOS hardware from smbios_firmware, no hypervisor leaves without the hypervisor bit;
# scripts/xen-identity.py then writes this deployment's identity over Xen's own strings,
# and its firmware files and lines into the guests' configs: docs/architecture/guest-identity.md
XEN_IDENTITY_PATCH := $(REPO_ROOT)/automation/xen-guest-identity.patch
# QEMU's CD-ROM answers INQUIRY with its ide-cd.model instead of "QEMU QEMU DVD-ROM";
# applied to the qemu-xen tree the Xen build clones
QEMU_CDROM_PATCH := $(REPO_ROOT)/automation/qemu-xen-cdrom-inquiry.patch
# QEMU's VGA card can answer with other PCI IDs than 1234:1111 and the subsystem 1af4:1100
# (VGA.vendor-id and the rest in device_model_args_hvm). No guest's config gives it any
QEMU_VGA_PATCH := $(REPO_ROOT)/automation/qemu-xen-vga-ids.patch
XEN_IDENTITY := $(REPO_ROOT)/scripts/xen-identity.py
# The guests' firmware files, from the identity (not tracked, like the identity)
GUEST_FIRMWARE := $(REPO_ROOT)/state/firmware
# OVMF is built from tianocore's edk2 instead of the xenbits mirror Config.mk names
OVMF_URL := https://github.com/tianocore/edk2.git
OVMF_REVISION := 2970e5699ba6267f3384ffab20f96647578aebc8
# volatility3 PR #650 (pdbconv with C++ types) is unmerged and its head is a
# personal fork's branch, so it is fetched by commit: a push there installs nothing
VOLATILITY3_PR650 := 7fe200e5f4611a676299dd67fd435a8dd9bec6e7
# Microsoft only serves the current Windows 11, so 23H2 comes from a mirror.
# Microsoft's SHA-256 for 23H2 English International x64, as reproduced at
# release by ginjfo.com and iguru.gr; Dom0's copy matched it 2026-10-24
WIN_ISO_URL := https://archive.org/download/win-11-23-h-2-english-international-x-64/Win11_23H2_EnglishInternational_x64.iso
WIN_ISO_SHA256 := 0eea13c537e39cd1631b1758cd98847cf0d88bd0c32a8d69d9a02723ae79a612
UBUNTU_ISO_URL := https://releases.ubuntu.com/jammy/ubuntu-22.04.5-live-server-amd64.iso
# From releases.ubuntu.com/jammy/SHA256SUMS, whose SHA256SUMS.gpg verified on
# 2026-11-03 against the Ubuntu CD Image Automatic Signing Key (2012),
# 8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092. Checked before every use,
# not only after a download (review M-1).
UBUNTU_ISO_SHA256 := 9bc6028870aef3f74f4e16b900008179e78b130e6b0b9a140635434a46aa98b0
# FakeNet-NG: the commit tag v3.5 named on 2026-11-03. A tag can be moved, a
# commit cannot, so the install names the commit (review M-1).
FAKENET_COMMIT := 82c01b00f8da2f29fc4ae77c6f5546bb26dd8904
# What the platform DomU checks out: this checkout's HEAD. It must be pushed,
# since the DomU fetches it from GitHub, and web_sandbox fails at the checkout
# when it is not. Until 2026-11-03 the DomU got whatever the default branch's
# tip was at the time, reviewed or not (review M-1).
# make does not see it when this command fails, and --verify leaves nothing
# then instead of the word HEAD: web_sandbox refuses an empty one.
PLATFORM_SHA ?= $(shell git -C $(REPO_ROOT) rev-parse --verify HEAD)
# Whose platform it is, asked before the first write of every target that writes to one: scripts/platform-owner.sh. That
# of another host, or one that does not say, needs CONFIRM_PLATFORM=<its address>, and only on the command line: what
# stands in Makefile.local or in the environment was not said for this run.
PLATFORM_OWNER := $(REPO_ROOT)/scripts/platform-owner.sh
PLATFORM_CONFIRMED = $(if $(filter command,$(origin CONFIRM_PLATFORM)),'$(CONFIRM_PLATFORM)')
PLATFORM_CHECK = $(PLATFORM_OWNER) check $(VMIP) $(PLATFORM_CONFIRMED)
# The installers vendored into the modified ISO: automation/win-installers.list
# names each file, the SHA-256 it had when it was listed and where it comes from.
WIN_INSTALLERS := $(REPO_ROOT)/misc/iso/win-installers
WIN_INSTALLERS_LIST := $(REPO_ROOT)/automation/win-installers.list
# The installers' mirror (2026-11-04): a static directory the platform's nginx
# serves to Dom0 over the internal CA, automation/win-installers-mirror.conf.
# `win_installers` fetches each file from here first and from the vendor's URL
# only when the mirror has no such file or is not there yet.
# `win_installers_mirror` publishes Dom0's cache to it. Why: Chrome's URL is an
# unversioned redirect. With the mirror, what the image gets is what this lab
# published once, not what a vendor serves today. Empty disables it. Not empty by
# itself when VMADDR is missing: the vendors' files would take the mirror's place unsaid.
INSTALLERS_MIRROR ?= $(if $(strip $(VMADDR)),https://$(VMIP):9100/win-installers,$(error VMADDR is not set, so the installers' mirror on the platform is not known. Put one of these in Makefile.local: VMADDR := 192.0.2.10/24 with the platform's address, or INSTALLERS_MIRROR := with nothing after it, to take the installers from their vendors))
INSTALLERS_MIRROR_CA ?= /etc/sandboxd/tls/ca.crt
INSTALLERS_MIRROR_DIR := /srv/vendor/win-installers
INSTALLERS_MIRROR_CONF := $(REPO_ROOT)/automation/win-installers-mirror.conf

# Of the package debian-archive-keyring
DEBIAN_KEYRING := /usr/share/keyrings/debian-archive-keyring.gpg

.PHONY: xen gpu_host web_vm web_sandbox sandboxd win_installers win_installers_mirror signature_sets platform_is_ours

xen:
	@echo "Building and installing Xen with the altp2m deadlock fix and RDTSC compensation, then reboot into it"
	set -e; \
	# Build Xen as from a shell, not as a sub-make of this one: a sub-make prints its \
	# directories, docs/Makefile reads the Xen version from a nested make's output, and \
	# pod2man then fails on --release=make[2]: Entering directory ... \
	unset MAKEFLAGS MFLAGS MAKELEVEL; \
	sudo apt-get install -y wget git bcc bin86 gawk bridge-utils iproute2 libcurl4-openssl-dev bzip2 libpci-dev build-essential make gcc clang libc6-dev linux-libc-dev zlib1g-dev libncurses5-dev patch libvncserver-dev libssl-dev libsdl-dev iasl libbz2-dev e2fslibs-dev git-core uuid-dev ocaml libx11-dev bison flex ocaml-findlib xz-utils gettext libyajl-dev libpixman-1-dev libaio-dev libfdt-dev cabextract libglib2.0-dev autoconf automake libtool libjson-c-dev libfuse-dev liblzma-dev autoconf-archive kpartx python3-dev python3-pip golang libsystemd-dev nasm ninja-build llvm lld python3-venv python3-setuptools; \
	sudo apt-get install -y python3-pefile python3-construct; \
	cd $(REPO_ROOT); \
	git submodule update --init drakvuf; \
	# The builds here and in `make sandboxd` patch and move what is below it. `git status` \
	# keeps showing another commit of drakvuf, and `git -C drakvuf status` all of it \
	git config submodule.drakvuf.ignore dirty; \
	cd drakvuf; \
	# From the pinned commit every time: the identity rewrites strings the patches leave. \
	# Before the update, since an earlier run leaves all of it in the tree, and git does not \
	# check a moved pin out over a file it changed: the run would stop here, with the platform \
	# down (found 2026-12-31, before the pin moved to 4.22.1). A new clone has no tree yet \
	if [ -e xen/.git ]; then git -C xen checkout -- .; fi; \
	git submodule update --init xen; \
	cd xen; \
	git apply $(XEN_PATCH); \
	git apply $(XEN_RDTSC_PATCH); \
	git apply $(XEN_IDENTITY_PATCH); \
	python3 $(XEN_IDENTITY) patch-xen .; \
	sed -i -e 's|^OVMF_UPSTREAM_URL ?= .*|OVMF_UPSTREAM_URL ?= $(OVMF_URL)|' \
		-e 's|^OVMF_UPSTREAM_REVISION ?= .*|OVMF_UPSTREAM_REVISION ?= $(OVMF_REVISION)|' Config.mk; \
	grep -qx 'OVMF_UPSTREAM_REVISION ?= $(OVMF_REVISION)' Config.mk; \
	./configure --enable-githttp --enable-systemd --enable-ovmf --disable-pvshim; \
	# qemu-xen is cloned by the build, at its pin, so clone it now and patch it, \
	# from the pinned commit every time as the Xen tree is \
	make -C tools qemu-xen-dir-find; \
	git -C tools/qemu-xen-dir-remote checkout -- .; \
	git -C tools/qemu-xen-dir-remote apply $(QEMU_CDROM_PATCH); \
	git -C tools/qemu-xen-dir-remote apply $(QEMU_VGA_PATCH); \
	# Xen's install only adds to dist/install, and debball packs all of it: after a new \
	# release, the older one's hypervisor too, which GRUB would then list as well. The older \
	# package stays in dist/, so the new one is installed by its name \
	rm -rf dist/install; \
	make -j$$(nproc) dist-xen; \
	make -j$$(nproc) dist-tools; \
	make -j$$(nproc) debball; \
	# Anchored (2026-11-03). An argument that names no package and contains \
	# '*' is a POSIX regex to apt, matched as a SUBSTRING of every package \
	# name: 'xen*' is "xe, then any number of n", which selects libxext6, \
	# exempi and whatever else has "xe" in its name, with -y, and the \
	# || true hid the outcome. '^xen-' and '^libxen' select the distro's Xen \
	# packages and nothing else; the || true stays because a host with no \
	# such packages makes apt exit non-zero, and that is not a failure here. \
	sudo apt-get remove -y '^xen-' '^libxen' || true; \
	XEN_BUILT=$$(make -s --no-print-directory -C xen xenversion); \
	sudo apt install -y ./dist/xen-upstream-$$XEN_BUILT.deb; \
	# The boot line and Xen as the default entry, in the file grub-mkconfig reads last \
	sudo install -d /etc/default/grub.d; \
	$(XEN_GRUB) | sudo tee /etc/default/grub.d/xen.cfg >/dev/null; \
	sudo sed -i '/^GRUB_CMDLINE_XEN_DEFAULT=/d' /etc/default/grub; \
	echo "/usr/local/lib" | sudo tee /etc/ld.so.conf.d/xen.conf >/dev/null; \
	sudo ldconfig; \
	grep -qxF "none /proc/xen xenfs defaults,nofail 0 0" /etc/fstab || \
		echo "none /proc/xen xenfs defaults,nofail 0 0" | sudo tee -a /etc/fstab >/dev/null; \
	for m in xen-evtchn xen-privcmd xen-gntdev; do \
		grep -qx "$$m" /etc/modules || echo "$$m" | sudo tee -a /etc/modules >/dev/null; \
	done; \
	# xenstored.service, not xencommons.service (2026-11-03). The tree ships \
	# no xencommons unit: that name is the init script systemd's generator \
	# wraps, which repeats what the units already did and fails on every \
	# boot -- automation/xen-rdtsc-poc.service has carried that note since it \
	# was written, and the poc unit itself Requires xenstored.service. \
	sudo systemctl enable xenstored.service; \
	sudo systemctl enable xen-qemu-dom0-disk-backend.service; \
	sudo systemctl enable xen-init-dom0.service; \
	sudo systemctl enable xenconsoled.service; \
	# rdtsc-poc=1 makes the guests' RDTSCs exit; the 'd' key, once per boot, compensates them \
	sudo install -m 0644 $(REPO_ROOT)/automation/xen-rdtsc-poc.service /etc/systemd/system/xen-rdtsc-poc.service; \
	sudo systemctl daemon-reload; \
	# Not without the option: Xen would then report a compensation that no guest has \
	sudo systemctl $(if $(filter 1,$(RDTSC_POC)),enable,disable) xen-rdtsc-poc.service; \
	sudo update-grub2; \
	sudo grep -q "multiboot2.*altp2m=1" /boot/grub/grub.cfg || { echo "update-grub2 wrote no Xen entry"; exit 1; }; \
	if sudo grep -q "multiboot2.*rdtsc-poc=1" /boot/grub/grub.cfg; then POC=1; else POC=0; fi; \
	[ "$$POC" = "$(strip $(RDTSC_POC))" ] || { echo "RDTSC_POC is $(strip $(RDTSC_POC)), but the Xen entry has rdtsc-poc=$$POC"; exit 1; }; \
	[ "$$POC" = 1 ] || echo "RDTSC compensation is OFF (RDTSC_POC := 0): a sample that times itself detects the sandbox"; \
	echo "Xen installed, reboot to start it"

# Dom0's half of GPU_PCI on a host that already runs Xen; `make xen` sets the same.
gpu_host:
	@set -e; \
	test -n "$(GPU_PCI)" || { echo "GPU_PCI is empty: set it in Makefile.local (docs/runbooks/19-gpu-passthrough.md)" >&2; exit 1; }; \
	CFG=/etc/default/grub.d/xen.cfg; \
	grep -q '^GRUB_CMDLINE_LINUX_XEN_REPLACE_DEFAULT=".*"$$' $$CFG || { echo "$$CFG does not set Dom0's kernel line: make xen first" >&2; exit 1; }; \
	install -m 0644 $(REPO_ROOT)/automation/xen-pciback.conf /etc/modprobe.d/xen-pciback.conf; \
	grep -qx xen-pciback /etc/initramfs-tools/modules || echo xen-pciback >> /etc/initramfs-tools/modules; \
	# Only this setting: the rest of the file is the boot line this host runs \
	sed -i -E '/^GRUB_CMDLINE_LINUX_XEN_REPLACE_DEFAULT=/{s/ *xen-pciback\.hide=[^ "]*//g; s/"$$/ xen-pciback.hide=$(GPU_HIDE)"/}' $$CFG; \
	update-initramfs -u; \
	update-grub2; \
	grep -qF 'xen-pciback.hide=$(GPU_HIDE)' /boot/grub/grub.cfg || { echo "update-grub2 wrote no xen-pciback.hide" >&2; exit 1; }; \
	echo "Reboot if /proc/cmdline has no xen-pciback.hide=$(GPU_HIDE). Then xl pci-assignable-list prints: $(foreach f,$(GPU_PCI),0000:$(firstword $(subst @, ,$(f))))"

web_vm:
	@echo "Installing $(VM)..."
	# One shell for the whole recipe (.ONESHELL) and no && between its steps:
	# until 2026-11-03 a failed lvcreate was ignored and mkfs ran on the
	# volumes that already existed. The first failure now ends the run.
	set -e

	# The operator's public key, from Makefile.local. Refused here, before any
	# volume is touched: without it `make web_sandbox` has no way into the DomU.
	test -n '$(RSA_KEY)' || { echo "RSA_KEY is empty: put the operator's public key in Makefile.local, e.g. RSA_KEY := ssh-ed25519 AAAA... root@dom0" >&2; exit 1; }

	# Debian's keys (2026-12-29): Dom0 is Ubuntu, and a debootstrap that finds no
	# keyring for the suite says so and goes on. What came over plain HTTP then
	# ran as root on Dom0, in a chroot with its /dev, and became the platform.
	sudo apt install -y lvm2 debootstrap debian-archive-keyring
	test -s $(DEBIAN_KEYRING) || { echo "$(DEBIAN_KEYRING) is missing: nothing to check Debian's signature with" >&2; exit 1; }

	# The thin pool every guest volume lives in, created once, here, before
	# the first volume that needs it. Until 2026-11-03 it was created at the
	# END of `make sandboxd`, which failed on every re-run of that target.
	sudo lvs vg-root/thinpool >/dev/null 2>&1 || sudo lvcreate --type thin-pool -l 90%FREE --poolmetadatasize 16G -n thinpool vg-root

	# This target builds a NEW platform. A second run must never reach mkfs:
	# it would format the platform's root and the 512 G object store, which
	# the kernel refuses only while the DomU holds them open. Removing the
	# volumes is a deliberate act done by hand, never a side effect of make.
	for lv in $(VM) $(VM)_data; do if sudo lvs vg-root/$$lv >/dev/null 2>&1; then echo "vg-root/$$lv exists: refusing to build over a platform. To rebuild from nothing: xl destroy $(VM); lvremove vg-root/$(VM) vg-root/$(VM)_data -- by hand, on purpose." >&2; exit 1; fi; done

	sudo lvcreate -V 20G  --thin -n $(VM) vg-root/thinpool
	sudo lvcreate -V 512G --thin -n $(VM)_data vg-root/thinpool

	sudo mkfs.ext4 -L $(VM)-root /dev/vg-root/$(VM)
	sudo mkfs.ext4 -T largefile -L $(VM)-data /dev/vg-root/$(VM)_data

	sudo mkdir -p /mnt/$(VM)
	sudo mount /dev/vg-root/$(VM) /mnt/$(VM)

	sudo debootstrap \
		--force-check-gpg --keyring=$(DEBIAN_KEYRING) \
		--arch=amd64 \
		trixie \
		/mnt/$(VM) \
		http://deb.debian.org/debian/

	for d in dev dev/pts proc sys; do
		sudo mount --bind /$$d /mnt/$(VM)/$$d
	done


	sudo chroot /mnt/$(VM) /bin/bash -c '\
		set -e; \
		echo "$(VM)" > /etc/hostname; \
		echo "Input root password:"; \
		passwd root; \
		apt update; \
		apt install -y \
			linux-image-amd64 \
			systemd-sysv \
			ifupdown2 \
			openssh-server \
			ca-certificates \
			locales \
			sudo; \
		mkdir -p /srv/garagehq; \
		printf "%s\n" \
			"LABEL=$(VM)-root / ext4 errors=remount-ro 0 1" \
			"LABEL=$(VM)-data /srv/garagehq ext4 defaults 0 2" \
			> /etc/fstab; \
                mkdir -p /srv/garagehq; \
		printf "%s\n" \
			"auto lo" \
			"iface lo inet loopback" \
			"" \
			"auto eth0" \
			"iface eth0 inet static" \
			"    address $(PLATFORM_ADDRESS)" \
			"    gateway $(VMROUTE)" \
			> /etc/network/interfaces; \
		printf "%s\n" \
			"nameserver 1.1.1.1" \
			"nameserver 8.8.8.8" \
			> /etc/resolv.conf; \
		printf "%s\n" \
			"127.0.0.1 localhost" \
			"127.0.1.1 $(VM)" \
			"::1 localhost ip6-localhost ip6-loopback" \
			> /etc/hosts; \
	'

	# The key goes in from OUTSIDE the chroot (2026-11-03). Until then it was
	# spliced into the single-quoted `bash -c` script above as '$(RSA_KEY)':
	# the key's own quotes ended that string, its words became arguments of
	# bash instead of text of the script, and authorized_keys was never
	# written -- the DomU never got the key. Here no shell re-parses it: one
	# quoted word to printf, piped into install, which also sets the modes.
	sudo install -d -m 700 -o root -g root /mnt/$(VM)/root/.ssh
	printf '%s\n' '$(RSA_KEY)' | sudo install -m 600 -o root -g root /dev/stdin /mnt/$(VM)/root/.ssh/authorized_keys
	# And whose platform it is, so that web_sandbox and sandboxd need no CONFIRM_PLATFORM here
	sudo $(PLATFORM_OWNER) write /mnt/$(VM)

	sudo mkdir -p /var/lib/xen/$(VM)

	sudo cp /mnt/$(VM)/boot/vmlinuz-* \
		/var/lib/xen/$(VM)/vmlinuz

	sudo cp /mnt/$(VM)/boot/initrd.img-* \
		/var/lib/xen/$(VM)/initrd.img

	for d in sys proc dev/pts dev; do
		sudo umount /mnt/$(VM)/$$d
	done

	sudo umount /mnt/$(VM)

	$(PLATFORM_SIZE)sudo xl create $(PLATFORM_CFG)

web_sandbox:
	# No `bash -c`: ssh joins its arguments, so it would run only `apt`.
	#
	# Safe to run again since 2026-11-03. Until then a second run dropped the
	# Postgres cluster -- every job row and manifest -- cloned over an
	# existing checkout, rewrote /etc/garage.toml with new secrets over the
	# live store, appended a second JWT key to api.env and moved a new CA
	# inside the old one. Each thing it would create is kept when it already
	# exists.
	#
	# It ends at its first failure, here and on the platform (2027-01-01). Until
	# then it went on when one of its first two ssh calls failed, and restarted
	# the API. `set -e` does not see every failure: not that of a command inside
	# an `if`, nor one before the last `&&` of a line. So what has to succeed
	# stands by itself below, or says `exit 1`. And grep has three answers: 0 is
	# yes, 1 is no, and 2 is that it could not look, which is never taken for a no.
	# test_makefile_web_sandbox.py lets every command fail in turn.
	set -e -o pipefail
	# Without a commit, `git checkout --detach` leaves the platform on its old one and ends well
	SHA="$(PLATFORM_SHA)"
	[ -n "$$SHA" ] || { echo "git does not say which commit this checkout is at, so there is nothing to deploy. Nothing was changed on the platform" >&2; exit 1; }
	$(PLATFORM_CHECK)
	#
	# Nothing here drops a database or a cluster. Until 2027-01-01 a new platform got
	# a cluster of its own, only for its locale, and a Postgres that did not answer
	# was taken for a new one. createdb gives the one database that locale on any
	# cluster. A platform that has an api.env, which is written after the database,
	# gets no empty one in place of one that is gone.
	ssh root@$(VMIP) 'set -e; export LANG=C.UTF-8 LC_ALL=C.UTF-8; apt update; \
	apt install -y postgresql postgresql-contrib python3 python3-venv python3-pip ca-certificates curl gnupg git libmagic1t64; \
	systemctl enable --now postgresql; \
	useradd -r -m -s /usr/sbin/nologin platform || true; \
	DBS=$$(su - postgres -c "psql -Atc \"SELECT string_agg(datname, chr(32)) FROM pg_database\"") || { echo "Postgres does not list its databases. Nothing was dropped: repair it and run this again (docs/TROUBLESHOOTING.md)" >&2; exit 1; }; \
	case " $$DBS " in *" sandbox_platform "*) echo "sandbox_platform exists: keeping it";; \
	*) [ ! -e /etc/sandbox_platform/api.env ] || { echo "This platform is not new, but Postgres has no database sandbox_platform. Nothing was dropped: see docs/TROUBLESHOOTING.md. Postgres has: $$DBS" >&2; exit 1; }; \
	su - postgres -c "createuser platform" || true; \
	su - postgres -c "createdb -O platform -E UTF8 --locale=C.UTF-8 -T template0 sandbox_platform";; \
	esac; \
	su - platform -s /bin/bash -c "psql -d sandbox_platform -tAc \"select current_user\""; \
	apt-get install -y git; \
	install -d -o platform -g platform /opt/platform; \
	if [ ! -d /opt/platform/src/.git ]; then su - platform -s /bin/bash -c "git clone --no-checkout https://github.com/evilbootloader/drakvuf-multios-sandbox.git /opt/platform/src"; fi; \
	su - platform -s /bin/bash -c "git -C /opt/platform/src fetch --quiet origin && git -C /opt/platform/src checkout --quiet --detach '"$$SHA"' && git -C /opt/platform/src log -1 --format=\"platform at %h %s\""; \
	su - platform -s /bin/bash -c "set -e; cd /opt/platform/src/platform; \
	python3 -m venv .venv; \
	.venv/bin/pip install --require-hashes -r requirements.txt; \
	export DATABASE_URL=\"postgresql:///sandbox_platform\"; \
	.venv/bin/python migrations/run.py --status; \
	.venv/bin/python migrations/run.py; \
	"; \
	curl -fsSLo /usr/local/bin/garage.new "https://garagehq.deuxfleurs.fr/_releases/$(GARAGE_V)/x86_64-unknown-linux-musl/garage"; \
	echo "$(GARAGE_SHA256)  /usr/local/bin/garage.new" | sha256sum -c -; \
	install -m 755 -o root -g root /usr/local/bin/garage.new /usr/local/bin/garage; \
	rm /usr/local/bin/garage.new; \
	id garage >/dev/null 2>&1 || adduser --system --group --no-create-home --home /nonexistent garage; \
	if [ -f /etc/garage.toml ]; then echo "/etc/garage.toml exists: keeping the store, its secrets and its layout"; FIRST=0; else FIRST=1; \
	RPC_SECRET=$$(openssl rand -hex 32); \
	ADMIN_TOKEN=$$(openssl rand -base64 32); \
	mkdir -p /srv/garagehq/meta /srv/garagehq/data; \
	chown -R garage:garage /srv/garagehq; \
	(umask 077; printf "%s\n" \
	"metadata_dir = \"/srv/garagehq/meta\"" \
	"data_dir     = \"/srv/garagehq/data\"" \
	"db_engine    = \"lmdb\"" \
	"" \
	"# One node. The lab has one." \
	"replication_factor = 1" \
	"" \
	"rpc_bind_addr   = \"127.0.0.1:3901\"" \
	"rpc_public_addr = \"127.0.0.1:3901\"" \
	"rpc_secret      = \"$$RPC_SECRET\"" \
	"" \
	"compression_level = 1" \
	"" \
	"[s3_api]" \
	"# MUST equal S3_REGION in /etc/sandbox_platform/api.env. The region is part of" \
	"# the SigV4 signing scope, so a mismatch fails every presigned URL with a 403" \
	"# that discusses signatures and never mentions regions." \
	"s3_region     = \"eu-central-1\"" \
	"api_bind_addr = \"127.0.0.1:3900\"" \
	"# root_domain is deliberately UNSET. Every client here uses path-style" \
	"# addressing \(objects.py pins addressing_style=\"path\"\), and with no root_domain" \
	"# a Host header can never be read as a bucket name." \
	"" \
	"[admin]" \
	"api_bind_addr = \"127.0.0.1:3903\"" \
	"admin_token   = \"$$ADMIN_TOKEN\"" > /etc/garage.toml.new); \
	chown root:garage /etc/garage.toml.new; chmod 640 /etc/garage.toml.new; mv /etc/garage.toml.new /etc/garage.toml; fi; \
	printf "%s\n" \
	"[Unit]" \
	"Description=Garage object store (analysis bucket)" \
	"After=network-online.target" \
	"Wants=network-online.target" \
	"" \
	"[Service]" \
	"Environment=RUST_LOG=garage=info" \
	"ExecStart=/usr/local/bin/garage server" \
	"User=garage" \
	"Group=garage" \
	"Restart=always" \
	"RestartSec=5" \
	"LimitNOFILE=65536" \
	"# So that a store that takes too much ends alone, and not the database or the" \
	"# API beside it. Measured on v2.4.1, 2026-12-30: 5 GiB up in parts and back" \
	"# take 40 to 110 MiB beside the file cache, and are as fast with 512M and 1G" \
	"# as with 2G. Eight forms made for it, 20,000 fields of 16 KiB each, took 1 GiB." \
	"MemoryMax=1G" \
	"MemorySwapMax=0" \
	"NoNewPrivileges=true" \
	"ProtectSystem=strict" \
	"ProtectHome=true" \
	"PrivateTmp=true" \
	"ReadWritePaths=/srv/garagehq" \
	"" \
	"[Install]" \
	"WantedBy=multi-user.target " > /etc/systemd/system/garage.service; \
	systemctl daemon-reload; systemctl stop garage; sleep 3; systemctl enable garage; systemctl start garage; sleep 3; \
	G="garage -c /etc/garage.toml"; \
	$$G status; \
	if [ "$$FIRST" = 1 ]; then NODE=$$($$G node id -q | cut -d@ -f1) ; \
	$$G layout assign -z lab -c $(S3_QUOTA)G "$$NODE"; \
	$$G layout apply --version 1; fi; \
	$$G layout show; \
	$$G status; \
	mkdir -p /etc/sandbox_platform ; \
	chown platform:platform /etc/sandbox_platform ; \
	chmod 750 /etc/sandbox_platform ; \
	BROWSER_ORIGIN=https://$(SANDBOX_WEB) BUCKET_QUOTA=$(S3_QUOTA)GiB RETENTION_DAYS=$(S3_RETENTION) /opt/platform/src/platform/garage/provision.sh; \
	'
	JWT_KEY=$$(openssl rand -hex 32)
	sed -e 's|@VMIP@|$(VMIP)|g' -e 's|@SANDBOX_WEB@|$(SANDBOX_WEB)|g' \
	    -e 's|@RETENTION_DAYS@|$(S3_RETENTION)|g' \
	    -e 's|@ANALYSIS_USERNAME@|$(ANALYSIS_VM_USER)|g' \
	    -e "s|@JWT_SIGNING_KEY@|$$JWT_KEY|" \
	    $(REPO_ROOT)/automation/api.env.example \
	  | ssh root@$(VMIP) 'set -e; K=0; grep -q "^JWT_SIGNING_KEY=" /etc/sandbox_platform/api.env || K=$$?; \
	case $$K in 0) echo "api.env already rendered: keeping it"; cat >/dev/null;; \
	1) umask 077; cat >> /etc/sandbox_platform/api.env;; \
	*) echo "api.env cannot be read. It was not changed" >&2; exit 1;; esac'
	# Appended, not written: provision.sh put the S3 keys in that file first.
	# A placeholder left unrendered is a failure, not a line in the output.
	#
	# The CA (2026-11-03). This target has no workstation to make the CA on,
	# so it makes it on the DomU, which tls/README.md forbids for the root
	# key, and until now it LEFT it there, owned by the user the API runs as:
	# code execution in the API could mint certificates Dom0 trusts. Now the
	# three leaf certificates are issued and ca.key is destroyed in the same
	# breath, so on a Makefile-built platform the root key exists nowhere.
	# The cost: a renewal (leaves last 825 days) is a new CA and a new trust
	# anchor on Dom0, which `make sandboxd` installs. A ca.key found on the
	# platform at any later run stops the run and says how to remove it. What is
	# in the checkout's tls/ca was never in use: a key there without its
	# certificate is of a run that failed between the two, and is made again.
	#
	# The browser's front on 443 (automation/web-front.conf). Two lines of an
	# api.env from before it are brought up to date. No client-address header:
	# behind the front every user would share one login limit. And uploads
	# signed for another address than the front's, the store's port say, are
	# what the browser blocks. The front's certificate is sandbox_web until the
	# operator puts their own in /etc/nginx/tls/web.crt and web.key: a pair the
	# internal CA did not issue is kept. The three requests at the end are its
	# three routes.
	#
	# upload-ticket.conf is what nginx checks an upload's ticket with (2026-12-30,
	# platform/sandbox_platform/upload_ticket.py), made from the S3 key in api.env.
	# On every run, because provision.sh may have changed that key; in one move,
	# because nginx does not start without the file. The key goes from api.env to
	# the program in the environment, never in an argument.
	ssh root@$(VMIP) 'set -e; K=0; grep -n "@[A-Z_]*@" /etc/sandbox_platform/api.env || K=$$?; \
	[ $$K = 1 ] || { echo "api.env: unrendered placeholder, or it cannot be read" >&2; exit 1; }; \
	sed -i -e "s/^TRUSTED_CLIENT_IP_HEADER=$$/&CF-Connecting-IP/" -e "s|^S3_PUBLIC_ENDPOINT=.*|S3_PUBLIC_ENDPOINT=https://$(SANDBOX_WEB)|" /etc/sandbox_platform/api.env; \
	chmod 600 /etc/sandbox_platform/api.env; \
	chown platform:platform /etc/sandbox_platform/api.env; \
	if [ -d /etc/sandbox_platform/tls ]; then echo "/etc/sandbox_platform/tls exists: keeping the certificates"; else \
	su - platform -s /bin/bash -c "set -e; export CA_ALLOW_HERE=1; [ -s /opt/platform/src/tls/ca/ca.crt ] || rm -f /opt/platform/src/tls/ca/ca.key; [ -f /opt/platform/src/tls/ca/ca.key ] || /opt/platform/src/tls/issue-cert.sh init; /opt/platform/src/tls/issue-cert.sh server sandbox_web 127.0.0.1 $(SANDBOX_WEB) $(VMIP); /opt/platform/src/tls/issue-cert.sh server s3bucket_web 127.0.0.1 $(SANDBOX_WEB) $(VMIP); /opt/platform/src/tls/issue-cert.sh server dom0-lab 127.0.0.1 $(SANDBOXDIP)"; \
	mv /opt/platform/src/tls/ca/ /etc/sandbox_platform/tls; \
	shred -u /etc/sandbox_platform/tls/ca.key /etc/sandbox_platform/tls/ca.srl 2>/dev/null || rm -f /etc/sandbox_platform/tls/ca.key /etc/sandbox_platform/tls/ca.srl; \
	openssl x509 -in /etc/sandbox_platform/tls/ca.crt -noout -fingerprint -sha256 -enddate; \
	echo "ca.key destroyed on this host; the three leaf certificates are issued for 825 days. A renewal is a new CA: rm -r /etc/sandbox_platform/tls; make web_sandbox; make sandboxd (installs the new ca.crt on Dom0)."; \
	fi; \
	test ! -f /etc/sandbox_platform/tls/ca.key || { echo "/etc/sandbox_platform/tls/ca.key exists on the platform. The CA root key must not live here (tls/README.md, Custody): shred -u /etc/sandbox_platform/tls/ca.key /etc/sandbox_platform/tls/ca.srl, then run this again." >&2; exit 1; }; \
	chown -R platform:platform /etc/sandbox_platform/; \
	printf "%s\n" \
	"[Unit]" \
	"Description=DRAKVUF sandbox platform API" \
	"After=network.target postgresql.service" \
	"Wants=postgresql.service" \
	"[Service]" \
	"User=platform" \
	"Group=platform" \
	"WorkingDirectory=/opt/platform/src/platform" \
	"EnvironmentFile=/etc/sandbox_platform/api.env" \
	"ExecStart=/opt/platform/src/platform/.venv/bin/python -m uvicorn \\" \
	"    sandbox_platform.app:app \\" \
	"    --loop sandbox_platform.server:new_loop \\" \
	"    --http sandbox_platform.server:Protocol \\" \
	"    --ws-max-size 1048576 \\" \
	"    --host $(VMIP) --port 8000 \\" \
	"    --ssl-certfile /etc/sandbox_platform/tls/sandbox_web.crt \\" \
	"    --ssl-keyfile  /etc/sandbox_platform/tls/sandbox_web.key \\" \
	"    --ssl-ca-certs /etc/sandbox_platform/tls/ca.crt" \
	"Restart=on-failure" \
	"RestartSec=5" \
	"# The two flags above bound the connections (platform/sandbox_platform/server.py)." \
	"LimitNOFILE=8192" \
	"" \
	"# The service reads a sample only as a stream and writes none." \
	"ProtectSystem=strict" \
	"ProtectHome=true" \
	"PrivateTmp=true" \
	"NoNewPrivileges=true" \
	"" \
	"[Install]" \
	"WantedBy=multi-user.target" > /etc/systemd/system/sandbox-api.service
	systemctl daemon-reload; \
	systemctl enable sandbox-api; \
	systemctl restart sandbox-api; \
	systemctl status sandbox-api --no-pager | head -5; \
	apt-get install -y nginx; \
	rm -f /etc/nginx/sites-enabled/default; \
	install -d -m 700 -o root -g root /etc/nginx/tls; \
	install -m 600 -o root -g root /etc/sandbox_platform/tls/s3bucket_web.crt  /etc/nginx/tls/objects.crt; \
	install -m 600 -o root -g root /etc/sandbox_platform/tls/s3bucket_web.key /etc/nginx/tls/objects.key; \
	install -m 644 -o root -g root \
	/opt/platform/src/platform/garage/objects.conf \
	/etc/nginx/conf.d/objects.conf; \
	sed -i "s/192.168.1.10/$(VMIP)/g" /etc/nginx/conf.d/objects.conf ; \
	if [ -f /etc/nginx/tls/web.crt ] && ! openssl x509 -in /etc/nginx/tls/web.crt -noout -issuer | grep -q "DRAKVUF sandbox internal CA"; then echo "/etc/nginx/tls/web.crt was not issued by the internal CA: keeping it"; else \
	install -m 600 -o root -g root /etc/sandbox_platform/tls/sandbox_web.crt /etc/nginx/tls/web.crt; \
	install -m 600 -o root -g root /etc/sandbox_platform/tls/sandbox_web.key /etc/nginx/tls/web.key; fi; \
	sed -e "s|@VMIP@|$(VMIP)|g" -e "s|@SANDBOX_WEB@|$(SANDBOX_WEB)|g" /opt/platform/src/automation/web-front.conf > /etc/nginx/conf.d/web-front.conf; \
	set -a; . /etc/sandbox_platform/api.env; set +a; \
	install -m 640 -o root -g root /dev/null /etc/nginx/upload-ticket.conf.new; \
	PYTHONPATH=/opt/platform/src/platform /opt/platform/src/platform/.venv/bin/python -m sandbox_platform.upload_ticket > /etc/nginx/upload-ticket.conf.new; \
	mv /etc/nginx/upload-ticket.conf.new /etc/nginx/upload-ticket.conf; \
	nginx -t; \
	systemctl restart nginx; \
	/opt/platform/src/platform/.venv/bin/python \
	  /opt/platform/src/platform/garage/conformance.py \
	    --front  https://$(VMIP):9000 \
	    --direct http://127.0.0.1:3900 \
	    --origin https://$(SANDBOX_WEB) \
	    --ca /etc/sandbox_platform/tls/ca.crt; \
	for want in 200/healthz 404/api/v1/worker/claim 403/analysis; do \
	got=$$(curl -ksS -o /dev/null -w "%{http_code}" --retry 10 --retry-delay 1 --resolve "$(SANDBOX_WEB):443:$(VMIP)" "https://$(SANDBOX_WEB)/$${want#*/}"); \
	echo "https://$(SANDBOX_WEB)/$${want#*/}: $$got"; \
	[ "$$got" = "$${want%%/*}" ] || { echo "the web front should have answered $${want%%/*}" >&2; exit 1; }; done; \
	cd /opt/platform/src/platform; \
	MADE=$$(sudo -u platform DATABASE_URL=postgresql:///sandbox_platform \
	 .venv/bin/python create_worker.py $(WORKER_ID) 2>&1) || case "$$MADE" in \
	*"already exists"*) MADE="worker $(WORKER_ID) exists already; make sandboxd rotates its token";; \
	*) echo "$$MADE" >&2; exit 1;; esac; \
	echo "$$MADE"; \
	'

sandboxd:
	@echo "Installing libvmi, drakvuf and sandboxd orquestrator"
	set -e; \
	# Before an hour of building. A platform that the next line has to start is asked before the certificates \
	$(PLATFORM_OWNER) check --early $(VMIP) $(PLATFORM_CONFIRMED); \
	# Nor build for an hour on a host where no guest fits \
	$(PLATFORM_SIZE)$(CLONE_MIB) >/dev/null; \
	xl domid $(VM) || xl create $(PLATFORM_CFG) || echo "Run make web_vm and make web_sandbox"; \
	cd $(REPO_ROOT); \
	git submodule sync; \
	git submodule update --init; \
	# As in `make xen` \
	git config submodule.drakvuf.ignore dirty; \
	cd drakvuf; \
	# libvmi moved to the evilbootloader fork, sync brings an existing checkout along \
	git submodule sync; \
	# An earlier run left volatility3 on PR 650 with our patch in pdbconv.py (below), \
	# and the update does not check its pin out over a changed file: every run but \
	# the first stopped here until 2026-12-30. Only our patch is taken out. With an \
	# edit of somebody else's in that file it still stops, and leaves the edit alone \
	if [ -e volatility3/.git ] && git -C volatility3 apply --reverse --check $(REPO_ROOT)/automation/volatility3-pdbconv.patch 2>/dev/null; then \
		git -C volatility3 apply --reverse $(REPO_ROOT)/automation/volatility3-pdbconv.patch; \
	fi; \
	git submodule update --init; \
	cd libvmi; \
	autoreconf -vif; \
	./configure --enable-page-cache=8192 --disable-kvm --disable-bareflank --disable-file; \
	make; \
	make install; \
	if [ -n "$$LD_LIBRARY_PATH" ]; then \
		echo 'export LD_LIBRARY_PATH=$$LD_LIBRARY_PATH:/usr/local/lib' >> ~/.bashrc; \
	else \
		echo 'export LD_LIBRARY_PATH=/usr/local/lib' >> ~/.bashrc; \
	fi; \
	cd $(REPO_ROOT)/drakvuf/volatility3; \
	git fetch origin $(VOLATILITY3_PR650); \
	git switch -C pr-650 $(VOLATILITY3_PR650); \
	# pdbconv on the PDBs PR 650 cannot convert (.NET 8's 32-bit clrjit, \
	# 2026-11-15): automation/volatility3-pdbconv.patch, once. \
	git apply --reverse --check $(REPO_ROOT)/automation/volatility3-pdbconv.patch 2>/dev/null \
	    || git apply $(REPO_ROOT)/automation/volatility3-pdbconv.patch; \
	# Not installed (review L-7, 2026-11-04): scripts/windows-symbol-profiles.py \
	# runs pdbconv.py out of this checkout with PYTHONPATH set to it, and a \
	# system-wide install of a pull-request branch was what it had to work \
	# around. pdbconv's own imports come from the distribution instead. \
	sudo apt-get install -y python3-pefile python3-construct meson openvswitch-switch tcpdump 7zip tmux; \
	# hidsim's --hid-monitor-gui reads buttons off the guest's screen with \
	# tesseract (drakvuf/src/plugins/hidsim/gui/screen_buttons.cpp). Without \
	# the library DRAKVUF builds, says so when asked, and presses nothing. \
	sudo apt-get install -y libtesseract-dev tesseract-ocr-eng; \
	cd $(REPO_ROOT)/drakvuf; \
	# threadsafety: required by --parallel-events. On a build/ that exists, \
	# plain `meson setup` is a no-op that keeps the old options and the old \
	# `git describe` banner (review L-8): reconfigure it. \
	if [ -f build/build.ninja ]; then meson setup --reconfigure build --native-file llvm.ini -Dthreadsafety=true; \
	else meson setup build --native-file llvm.ini -Dthreadsafety=true; fi; \
	ninja -C build; \
	ninja -C build install; \
	# Egress responders: tor, one for each VLAN, for `tor`, FakeNet-NG for `simulated`, docs/runbooks/13-verify-egress-modes.md \
	# psmisc for `fuser` (2026-11-04): the evasion searches refuse to start \
	# unless they can see whether sandboxd holds /run/lock/sandboxd.lock, and \
	# no target installed it -- the first search stopped on that. \
	# conntrack (2026-12-24) for the end of a job's network, sandboxd/egress.py argv_revoke \
	apt-get install -y tor python3-pip python3-venv psmisc conntrack; \
	install -m 0644 $(REPO_ROOT)/automation/torrc /etc/tor/drakvuf.torrc; \
	install -m 0644 $(REPO_ROOT)/automation/tor-ports.sh /etc/tor/drakvuf-ports.sh; \
	install -m 0644 $(REPO_ROOT)/automation/drakvuf-tor@.service /etc/systemd/system/; \
	# The package's own tor, which served every clone until 2026-12-25. Nothing uses it any more \
	systemctl disable --now tor.service; \
	systemctl stop tor@default.service; \
	rm -f /etc/systemd/system/tor@default.service.d/drakvuf.conf; \
	systemctl daemon-reload; \
	python3 -m venv /opt/fakenet-ng; \
	/opt/fakenet-ng/bin/pip install --require-hashes -r $(REPO_ROOT)/automation/fakenet-requirements.txt; \
	# Reinstalled before patching, every time: patch --forward skips a file it finds partly patched \
	/opt/fakenet-ng/bin/pip install --no-deps --force-reinstall 'git+https://github.com/mandiant/flare-fakenet-ng@$(FAKENET_COMMIT)'; \
	install -m 0644 $(REPO_ROOT)/automation/fakenet.ini /etc/fakenet.ini; \
	# The raw listeners' custom response, resolved against fakenet.ini's directory \
	install -m 0644 $(REPO_ROOT)/automation/fakenet-custom.ini /etc/fakenet-custom.ini; \
	install -m 0644 $(REPO_ROOT)/automation/fakenet_raw_silent.py /etc/fakenet_raw_silent.py; \
	mkdir -p /var/lib/fakenet/root; \
	SP="$$(/opt/fakenet-ng/bin/python -c 'import fakenet, os; print(os.path.dirname(os.path.dirname(fakenet.__file__)))')"; \
	patch -p1 --forward -d "$$SP" < $(REPO_ROOT)/automation/fakenet-divert-no.patch; \
	# The patch can fail silently, each count below is one of its changes \
	test "$$(grep -c "conn.setblocking(0)" "$$SP/fakenet/listeners/ProxyListener.py")" -eq 1; \
	test "$$(grep -c "fn_addr = '0.0.0.0'" "$$SP/fakenet/fakenet.py")" -eq 2; \
	test "$$(grep -c "self.__diverter is None" "$$SP/fakenet/diverters/diverterbase.py")" -eq 3; \
	test "$$(grep -c "Inadmissible SNI" "$$SP/fakenet/listeners/ssl_utils/__init__.py")" -eq 1; \
	test "$$(grep -c "if diverter is not None else None" "$$SP/fakenet/listeners/ProxyListener.py")" -eq 1; \
	test "$$(grep -c "except ssl.SSLError" "$$SP/fakenet/listeners/ProxyListener.py")" -eq 1; \
	test "$$(grep -c "NoActiveMode, " "$$SP/fakenet/listeners/FTPListener.py")" -eq 2; \
	test "$$(grep -c "NoActiveMode, OwnAccounts, \|NothingKept[)]:" "$$SP/fakenet/listeners/FTPListener.py")" -eq 3; \
	test "$$(grep -c "client_has_data\|Queue.QUEUED\|def process_request" "$$SP/fakenet/listeners/ProxyListener.py")" -eq 5; \
	test "$$(grep -c "self.read_body\|ThreadingMixIn, http" "$$SP/fakenet/listeners/HTTPListener.py")" -eq 2; \
	test "$$(grep -c "self.read_mail" "$$SP/fakenet/listeners/SMTPListener.py")" -eq 1; \
	test "$$(grep -c "self.dumped < DUMPED" "$$SP/fakenet/listeners/RawListener.py")" -eq 1; \
	test "$$(grep -c "with self.lock:\|self.forget_names" "$$SP/fakenet/listeners/ssl_utils/__init__.py")" -eq 2; \
	install -m 0644 $(REPO_ROOT)/automation/fakenet.service /etc/systemd/system/; \
	install -m 0644 $(REPO_ROOT)/automation/drakvuf-egress.target /etc/systemd/system/; \
	systemctl daemon-reload; \
	systemctl enable --now drakvuf-egress.target; \
	# VLAN 1's tor, to see that it starts with these files: sandboxd starts one for each VLAN. \
	# Its ports are closed to the LAN first, one that runs already included. That one is not \
	# restarted: it can be a running job's, and sandboxd restarts it after the job. \
	sh /etc/tor/drakvuf-ports.sh; \
	systemctl start drakvuf-tor@1; \
	systemctl restart fakenet; \
	systemctl is-active drakvuf-tor@1 fakenet; \
	$(PLATFORM_CHECK); \
	mkdir /etc/sandboxd/tls -p; \
	# Each by its own name: into a directory, the other side could name the file \
	scp $(VMIP):/etc/sandbox_platform/tls/ca.crt /etc/sandboxd/tls/ca.crt; \
	scp $(VMIP):/etc/sandbox_platform/tls/dom0-lab.crt /etc/sandboxd/tls/dom0-lab.crt; \
	scp $(VMIP):/etc/sandbox_platform/tls/dom0-lab.key /etc/sandboxd/tls/dom0-lab.key; \
	cd $(REPO_ROOT); \
	python3 -m venv .venv-sandboxd; \
	.venv-sandboxd/bin/pip install --require-hashes -r sandboxd/requirements.txt; \
	# Dom0's lvm2 must never parse a clone volume: automation/lvmlocal.conf, \
	# appended once (its first pattern is the marker) and validated. \
	# An older block, which did not keep them all out, is replaced. A \
	# filter that hides vg-root would leave Dom0 without its root at the next \
	# boot, so the old file comes back if vg-root is not found with it. \
	if ! grep -qF '|nvme|mmcblk)[^/]*$$|' /etc/lvm/lvmlocal.conf 2>/dev/null; then \
		sudo touch /etc/lvm/lvmlocal.conf; \
		sudo cp -p /etc/lvm/lvmlocal.conf /etc/lvm/lvmlocal.conf.before-allowlist; \
		sudo sed -i -e '/^# DRAKVUF \(clone \)\?volumes/,/^}/{/^}/!d; s/^}//; /^$$/d}' -e '$$a\' /etc/lvm/lvmlocal.conf; \
		sudo tee -a /etc/lvm/lvmlocal.conf < $(REPO_ROOT)/automation/lvmlocal.conf >/dev/null; \
		if ! sudo vgs vg-root >/dev/null; then \
			sudo cp -p /etc/lvm/lvmlocal.conf.before-allowlist /etc/lvm/lvmlocal.conf; \
			echo 'automation/lvmlocal.conf hides vg-root on this host: old file restored, see its comment'; exit 1; \
		fi; \
	fi; \
	sudo lvmconfig --validate; \
	sudo lvmconfig devices/global_filter; \
	# Nor may mdadm make an array of one: automation/mdadm-dom0.conf. A DEVICE \
	# line of the operator's own adds to ours, and a host whose arrays lie on \
	# other devices would lose them at the next boot: both are said and left. \
	if [ -d /etc/mdadm ] && ! cmp -s $(REPO_ROOT)/automation/mdadm-dom0.conf /etc/mdadm/mdadm.conf.d/drakvuf.conf; then \
		if grep -qiE '^[[:space:]]*DEV' /etc/mdadm/mdadm.conf 2>/dev/null || ls /sys/block/md*/slaves 2>/dev/null | grep -qE '^(dm-|loop)'; then \
			echo 'NOT protected: mdadm can make an array of a clone volume. /etc/mdadm/mdadm.conf has a DEVICE line of its own, or an array of this host lies on dm or loop devices: see automation/mdadm-dom0.conf' >&2; \
		else \
			sudo install -D -m 755 $(REPO_ROOT)/automation/mdadm-dom0-initramfs /etc/initramfs-tools/hooks/drakvuf-mdadm; \
			sudo install -D -m 644 $(REPO_ROOT)/automation/mdadm-dom0.conf /etc/mdadm/mdadm.conf.d/drakvuf.conf; \
			sudo update-initramfs -u; \
		fi; \
	fi; \
	# sandboxd's environment, from automation/sandboxd.env.example. REPLACED, not
	# appended to: `>>` added a second copy of every line on each re-run. The
	# token is this host's own, rotated on the platform; written under umask 077
	# so it is never readable by anyone else, even for a moment.
	TOKEN=$$(ssh $(VMIP) 'sudo -u platform DATABASE_URL=postgresql:///sandbox_platform /opt/platform/src/platform/.venv/bin/python /opt/platform/src/platform/create_worker.py $(WORKER_ID) --rotate;' | grep -Eo 'WORKER_TOKEN=.*' | cut -d= -f2-); \
	# What the platform VM prints is the text of a less trusted machine. Below \
	# it is part of sed's program, and then of a file that root's shell sources: \
	# until 2026-12-24 `x$$(command)` in it ran here. So nothing passes but the \
	# shape create_worker.py makes, secrets.token_urlsafe(32). \
	case "$$TOKEN" in *[!A-Za-z0-9_-]*) TOKEN=;; esac; \
	if [ "$${#TOKEN}" -ne 43 ]; then \
		echo 'the platform VM printed no worker token of the known shape: sandboxd.env was not written. Look at that VM before running this again' >&2; exit 1; \
	fi; \
	# The host's RAM less Dom0's, the platform's and Xen's: scripts/host-size.py \
	TOTAL_MIB=$$($(CLONE_MIB)); \
	(umask 077; sed -e 's|@VMIP@|$(VMIP)|g' -e "s|@TOTAL_MIB@|$$TOTAL_MIB|" -e "s|@WORKER_TOKEN@|$$TOKEN|" -e 's|@WORKER_ID@|$(WORKER_ID)|' -e 's|@GPU_SETTING@|$(GPU_SETTING)|'$(HEADROOM_SETTING) \
		-e 's|@REPO_ROOT@|$(REPO_ROOT)|g' -e 's|@ANALYSIS_VM_USER@|$(ANALYSIS_VM_USER)|g' \
		$(REPO_ROOT)/automation/sandboxd.env.example > /etc/sandboxd/sandboxd.env.new); \
	# The injection PIDs survive a re-run: setup_hooks_* wrote them, and a \
	# daemon without them injects into PID 1 on Windows, which does not exist. \
	# The prefix also carries SANDBOXD_INJECTION_PID_WINDOWS_NETCFG. \
	grep -E '^SANDBOXD_INJECTION_PID_[A-Z_]+=[0-9]+$$' /etc/sandboxd/sandboxd.env >> /etc/sandboxd/sandboxd.env.new 2>/dev/null || true; \
	if grep -n '@[A-Z_]*@' /etc/sandboxd/sandboxd.env.new; then \
		echo 'sandboxd.env: unrendered placeholder' >&2; exit 1; \
	fi; \
	install -m 600 /etc/sandboxd/sandboxd.env.new /etc/sandboxd/sandboxd.env; \
	rm -f /etc/sandboxd/sandboxd.env.new; \
	# The analysis bridge, once: sandboxd refuses to run without it \
	ovs-vsctl --may-exist add-br xenbr1; \
	echo 'sandboxd is installed. Before its FIRST start on this host: run the evasion tests, or turn rdtsc-poc off knowing what then detects the sandbox. README.md, "Before the first start"'; \
	# Nothing is sed-edited into sandboxd/config.py any more (2026-11-03): the
	# checkout path and the analysis user travel in sandboxd.env above, which
	# config.py reads. The two seds that used to be here dirtied Dom0's
	# checkout on every deploy and stopped `git pull --ff-only` on the one file
	# the CPU partition is generated from.
	# The thin pool is no longer created here (Dom0's change, merged
	# 2026-11-03): it exists from the first `make web_vm`, and creating it at
	# the end of this target failed every re-run.



# The FLIRT sets sandboxd/samplehooks.py names a statically linked sample's
# library functions with: Hex-Rays' signature bundle, the
# signatures-bundles-<version>.zip published beside IDA Free, downloaded from
# Hex-Rays' portal (an account; not fetched here) and named by IDA_SIGNATURES,
# zipped or unpacked. scripts/install-ida-flirt.py unpacks what
# sandboxd/data/flirt-sets.txt names -- glibc and musl as Debian and Ubuntu
# built them, Visual C++'s static runtime, Go's standard library, Rust's of
# every release -- into sandboxd/data/flirt/ida/flirt/ (not tracked), about
# 400 MB of the bundle's 1.8 GB, in seconds; and asks GitHub for each Rust
# release's commit (git ls-remote), which names the set of a Rust program
# whose .comment is gone. Run again after adding a line to the list. Its own
# target, after `make sandboxd` for the venv. Without sets a stripped static
# sample is hooked by its Go table or not at all.
#
# Until 2026-11-23 this target built sets from Bootlin's toolchains and
# from Go and Rust releases (scripts/fetch-flirt-sets.py, an hour or more);
# samplehooks loads those only where the list names them, which is how a
# uClibc set -- the bundle has none -- is still had.
IDA_SIGNATURES ?=
signature_sets:
	set -e; \
	if [ -z "$(IDA_SIGNATURES)" ]; then \
		echo "make signature_sets IDA_SIGNATURES=<signatures-bundles-<version>.zip, or the directory it unpacks to>"; \
		exit 2; \
	fi; \
	cd $(REPO_ROOT); \
	.venv-sandboxd/bin/python scripts/install-ida-flirt.py "$(IDA_SIGNATURES)"


ubuntu_analysis_vm:
	@echo "Installing ubuntu analysis VM"; \
	set -e; \
	HASH=$$(openssl passwd -6 -salt "$$(openssl rand -hex 8)" '$(ANALYSIS_VM_PASS)'); \
	apt install cloud-image-utils wget -y;\
	mkdir -p $(REPO_ROOT)/misc/iso/cidata; \
	cd $(REPO_ROOT)/misc/iso/cidata; \
	\
	# DHCP stays on for the INSTALL, which fetches ubuntu-desktop and the \
	# updates over xenbr0, and is switched off in the installed system by the \
	# last two late-commands. Left on, systemd-networkd DHCPs eth0 from the \
	# netplan file cloud-init renders out of the installer network config, \
	# restarts DHCP when a restored clone regains carrier, and can drop the \
	# static address sandboxd gave it a moment earlier: the clone then reaches \
	# nothing in any egress mode, on some runs and not others (2026-11-11). \
	# The first fix disabled cloud-init network config and left no netplan \
	# file. The 2026-11-12 image built that way sent no DHCP, but NOTHING \
	# brought eth0 up: it was saved with the link down, sandboxd's default \
	# route was refused, and nothing left the clone (TROUBLESHOOTING). \
	# So cloud-init now renders a netplan file with eth0 under networkd and \
	# dhcp4 false: networkd brings the link up and runs no DHCP client. \
	# UNPROVEN until the next image built by this target, including whether \
	# networkd leaves sandboxd's address and route alone across the carrier \
	# loss and gain a restore causes. sandboxd sets the link up itself as \
	# well, so the 2026-11-12 image works without a rebuild. NetworkManager \
	# leaves eth0 alone either way (10-globally-managed-devices). The golden \
	# has no address when booted on its own; configure it by hand for \
	# maintenance. \
	\
	# Firefox is kept out of the image (2026-11-12, the operator's decision). \
	# On 22.04 the firefox deb is a placeholder whose preinst installs the \
	# Firefox snap through the LIVE INSTALLER's snapd, not the target's. \
	# Firefox 9181 and the mesa-2604 snap it pulls run their hooks with Rust \
	# coreutils' mkdir, /usr/lib/cargo/bin/coreutils/mkdir, which AppArmor \
	# denies there, with snapd 2.78, the current stable, installed as well: \
	# the deb fails to unpack and the install dies with apt's exit status 100 \
	# on ubuntu-desktop (TROUBLESHOOTING). jammy-updates' ubuntu-desktop and \
	# ubuntu-desktop-minimal only Recommend firefox, so a pin of -1 leaves it \
	# out and nothing else fails (apt-get -s against the jammy indexes). The \
	# pin lands in the target as /etc/apt/preferences.d/90curtin.pref and \
	# stays, so no later apt run in the golden pulls firefox back. The image \
	# has no browser. UNPROVEN until the next image built by this target. \
	\
	# `nopv` on the installed kernel's command line (2026-11-14, CANDIDATE, \
	# never booted). Linux finds Xen's CPUID leaves whatever the hypervisor \
	# bit and sets itself up as a Xen guest: the `xen` clocksource in \
	# /sys/devices/system/clocksource/clocksource0, /sys/hypervisor, /proc/xen. \
	# With nopv it still finds them (dmesg keeps "Hypervisor detected: Xen \
	# HVM") and runs as on bare hardware: TSC clocksource, LAPIC timer. \
	# guest-identity.md, section 4, has what has to be measured again. \
	printf "%s\n" \
	"#cloud-config" \
	"autoinstall:" \
	"  version: 1" \
	"  apt:" \
	"    preferences:" \
	"      - package: firefox" \
	"        pin: release o=Ubuntu" \
	"        pin-priority: -1" \
	"  identity:" \
	"    hostname: ubuntu" \
	"    password: \"$$HASH\"" \
	"    username: $(ANALYSIS_VM_USER)" \
	"  ssh:" \
	"    install-server: true" \
	"    authorized-keys:" \
	"      - $(RSA_KEY)" \
	"    allow-pw: false" \
	"  codecs:" \
	"    install: true" \
	"  packages:" \
	"    - ubuntu-desktop" \
	"    - git" \
	"    - curl" \
	"    - python3" \
	"    - p7zip-full" \
	"  timezone: \"Europe/Madrid\"" \
	"  updates: all" \
	"  shutdown: poweroff" \
	"  late-commands:" \
	"    - curtin in-target --target=/target -- apt-get install -y ubuntu-dbgsym-keyring" \
	"    - curtin in-target --target=/target -- sh -c 'printf \"Types\072 deb\nURIs\072 http://ddebs.ubuntu.com/\nSuites\072 \$$(lsb_release -cs) \$$(lsb_release -cs)-updates \$$(lsb_release -cs)-proposed\nComponents\072 main restricted universe multiverse\nSigned-By\072 /usr/share/keyrings/ubuntu-dbgsym-keyring.gpg\n\" | tee /etc/apt/sources.list.d/ddebs.sources'" \
	"    - curtin in-target --target=/target -- apt-get update" \
        "    - curtin in-target --target=/target -- bash -c 'KVER=\$$(ls /boot/vmlinuz-* | sed \"s|/boot/vmlinuz-||\" | sort -V | tail -1); apt-get install -y linux-image-\$${KVER}-dbgsym'" \
	"    - curtin in-target --target=/target -- mkdir -p /etc/gdm3" \
	"    - curtin in-target --target=/target -- sh -c 'printf \"[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=$(ANALYSIS_VM_USER)\n\" > /etc/gdm3/custom.conf'" \
	"    - curtin in-target --target=/target -- sed -i 's/^GRUB_CMDLINE_LINUX=\"/&net.ifnames=0 nopv /' /etc/default/grub" \
	"    - curtin in-target --target=/target -- update-grub" \
	"    - curtin in-target --target=/target -- sh -c 'printf \"network\072\n    version\072 2\n    renderer\072 networkd\n    ethernets\072\n        eth0\072\n            dhcp4\072 false\n\" > /etc/cloud/cloud.cfg.d/99-no-dhcp.cfg'" \
	"    - curtin in-target --target=/target -- sh -c 'rm -f /etc/netplan/*.yaml'" \
		"  keyboard:" \
	"    layout: \"es\"" > user-data; \
	touch meta-data; \
	cloud-localds \
		"$(REPO_ROOT)/misc/iso/seed.iso" \
		"$(REPO_ROOT)/misc/iso/cidata/user-data" \
		"$(REPO_ROOT)/misc/iso/cidata/meta-data"; \
	\
	# Downloaded once: 6 GB per run otherwise, and `wget -O` truncates the \
	# file before fetching, so a failed download used to leave nothing; the \
	# download lands in .part and is renamed whole. The checksum is checked \
	# on every run, download or not, against the signed list's value. The \
	# kernel and initrd come from the SAME server ISO the installer boots; \
	# until 2026-11-03 this mounted a desktop ISO nothing had downloaded. \
	test -f $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso || { wget "$(UBUNTU_ISO_URL)" -O $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso.part && mv $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso.part $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso; }; \
	echo "$(UBUNTU_ISO_SHA256)  $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso" | sha256sum -c -; \
	mount $(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso  /mnt; \
	cp /mnt/casper/initrd /mnt/casper/vmlinuz $(REPO_ROOT)/misc/iso/; \
	umount /mnt; \
	# The guest's hardware identity: docs/architecture/guest-identity.md \
	MAC=$$(python3 $(XEN_IDENTITY) mac ubuntu); \
	printf "%s\n" \
	"arch = 'x86_64'" \
	"name = 'ubuntu_analysis'" \
	"maxmem = $(GUEST_MIB)" \
	"memory = $(GUEST_MIB)" \
	"vcpus = $(GUEST_VCPUS)" \
	"maxvcpus = $(GUEST_VCPUS)" \
	"builder = 'hvm'" \
	"boot = 'cd'" \
	"hap = 1" \
	"on_poweroff = 'destroy'" \
	"on_reboot = 'restart'" \
	"on_crash = 'destroy'" \
	"vnc = 1" \
	"vnclisten = '127.0.0.1'" \
	"vga = 'stdvga'" \
	"usb = 1" \
	"usbdevice = 'tablet'" \
	"audio = 1" \
	"viridian = 1" \
	"cpuid = 'host,hypervisor=0'" \
	"altp2m = 2" \
	"shadow_memory = 128" \
	"vif = [ 'type=ioemu,model=e1000,mac=$$MAC,bridge=xenbr0' ]" \
	"disk = ['phy:/dev/vg-root/ubuntu,hda,w','file:$(REPO_ROOT)/misc/iso/seed.iso,hdb:cdrom,r','file:$(REPO_ROOT)/misc/iso/ubuntu-22.04.5-live-server-amd64.iso,hdc:cdrom,r']" \
	"kernel = '$(REPO_ROOT)/misc/iso/vmlinuz'" \
	"ramdisk = '$(REPO_ROOT)/misc/iso/initrd'" \
	"extra = 'autoinstall net.ifnames=0'" \
		> $(XEN_VMS)/ubuntu.cfg; \
	python3 $(XEN_IDENTITY) xl-cfg $(GUEST_FIRMWARE) >> $(XEN_VMS)/ubuntu.cfg; \
	sudo lvcreate -V 1T --thin -n ubuntu vg-root/thinpool; \
	xl create $(XEN_VMS)/ubuntu.cfg; \
	sed -Ei 's/^kernel.*|^ramdisk.*|^extra.*//g' $(XEN_VMS)/ubuntu.cfg;
	# TODO "/etc/lvm/lvm.conf" 12-baremetal-trial
	# thin_pool_autoextend_threshold = 80
	# thin_pool_autoextend_percent   = 20
	# sudo systemctl restart lvm2-monitor

win_installers:
	# What the Windows golden image installs, downloaded ONCE before any image
	# is built from it (2026-11-03). Until then misc/xen-vms/autounattend.xml
	# fetched every installer at install time, three of them from unversioned
	# redirects, and ran a script from a third-party host as SYSTEM.
	#
	# NOT compared with the SHA-256 in the list since 2026-12-30, the owner's
	# decision: the mirror's and the vendors' HTTPS are trusted. What they serve
	# on the day of the download is what every Windows clone has.
	#
	# The mirror first, the vendor second (2026-11-04). A file the mirror does
	# not have -- a fresh lab, a newly added installer -- comes from the vendor;
	# `win_installers_mirror` then publishes it.
	# wget's exit code decides, not its silence (review 2026-11-04, item 3):
	# 8 is the mirror answering without the file and 4 is no mirror to answer,
	# both the normal case before it exists, so they fall back to the vendor
	# and say which; 5 is a certificate that did not verify against the CA,
	# which is a misconfigured or tampered mirror and STOPS the run rather
	# than quietly detouring around it. --no-config so that no wgetrc on Dom0
	# can turn the verification off. A .part left by a refused fetch is removed
	# before the vendor's download, so a 404 body can never be renamed into
	# place.
	set -e; \
	mkdir -p $(WIN_INSTALLERS); \
	grep -vE '^\s*(#|$$)' $(WIN_INSTALLERS_LIST) | while read -r file _ url; do \
	  if [ ! -f "$(WIN_INSTALLERS)/$$file" ]; then \
	    rm -f "$(WIN_INSTALLERS)/$$file.part"; rc=0; \
	    if [ -n "$(INSTALLERS_MIRROR)" ] && [ -r "$(INSTALLERS_MIRROR_CA)" ]; then \
	      wget -q --no-config --ca-certificate="$(INSTALLERS_MIRROR_CA)" -O "$(WIN_INSTALLERS)/$$file.part" "$(INSTALLERS_MIRROR)/$$file" || rc=$$?; \
	    else rc=4; fi; \
	    case "$$rc" in \
	      0) echo "$$file: from the mirror";; \
	      5) echo "$$file: the mirror's certificate did not verify against $(INSTALLERS_MIRROR_CA). NOT falling back to the vendor: a mirror that is there and fails TLS is a stop, not a detour" >&2; exit 1;; \
	      8) rm -f "$(WIN_INSTALLERS)/$$file.part"; echo "$$file: not on the mirror (HTTP error), from the vendor: $$url"; wget -O "$(WIN_INSTALLERS)/$$file.part" "$$url";; \
	      *) rm -f "$(WIN_INSTALLERS)/$$file.part"; echo "$$file: mirror unreachable or unset (wget exit $$rc), from the vendor: $$url"; wget -O "$(WIN_INSTALLERS)/$$file.part" "$$url";; \
	    esac; \
	    mv "$(WIN_INSTALLERS)/$$file.part" "$(WIN_INSTALLERS)/$$file"; \
	  fi; \
	done

# For win_installers_mirror, which would download the installers before it asks
platform_is_ours:
	@$(PLATFORM_CHECK)

win_installers_mirror: platform_is_ours win_installers
	# Publishes Dom0's cache to the platform's mirror (2026-11-04): every file
	# is copied to a .part name, renamed into place, and the nginx listener
	# installed or refreshed from automation/win-installers-mirror.conf. Then
	# every file is fetched back THROUGH the mirror and compared with Dom0's, so
	# a mirror that serves the wrong thing, or nothing, fails here and not in
	# the next Windows build. The list's hashes are not looked at. LAN only: the
	# tunnel's ingress names 8000 and 9000 and nothing else. The ssh inside
	# the loop is `ssh -n` (review 2026-11-04, item 1): without it ssh drains
	# the loop's stdin, the rest of the list, and only the first file is
	# published -- evasion-tests/search_common.sh met the same thing.
	set -e; \
	test -n "$(INSTALLERS_MIRROR)" || { echo "INSTALLERS_MIRROR is empty: nothing to publish to" >&2; exit 1; }; \
	test -r "$(INSTALLERS_MIRROR_CA)" || { echo "$(INSTALLERS_MIRROR_CA) is not readable: run make sandboxd first, it installs the CA Dom0 verifies the mirror with" >&2; exit 1; }; \
	$(PLATFORM_CHECK); \
	ssh root@$(VMIP) 'install -d -m 755 -o root -g root $(INSTALLERS_MIRROR_DIR)'; \
	grep -vE '^\s*(#|$$)' $(WIN_INSTALLERS_LIST) | while read -r file _ _; do \
	  scp -q "$(WIN_INSTALLERS)/$$file" "root@$(VMIP):$(INSTALLERS_MIRROR_DIR)/$$file.part"; \
	  ssh -n root@$(VMIP) "chmod 644 '$(INSTALLERS_MIRROR_DIR)/$$file.part' && mv '$(INSTALLERS_MIRROR_DIR)/$$file.part' '$(INSTALLERS_MIRROR_DIR)/$$file'"; \
	  echo "$$file: published"; \
	done; \
	sed -e 's|@VMIP@|$(VMIP)|g' -e 's|@MIRROR_DIR@|$(INSTALLERS_MIRROR_DIR)|g' $(INSTALLERS_MIRROR_CONF) | ssh root@$(VMIP) 'cat > /etc/nginx/conf.d/win-installers-mirror.conf && nginx -t && systemctl reload nginx'; \
	grep -vE '^\s*(#|$$)' $(WIN_INSTALLERS_LIST) | while read -r file _ _; do \
	  if wget -q --no-config --ca-certificate="$(INSTALLERS_MIRROR_CA)" -O - "$(INSTALLERS_MIRROR)/$$file" | cmp -s - "$(WIN_INSTALLERS)/$$file"; then echo "$$file: served by the mirror, the same file"; \
	  else echo "$$file: the mirror serves something else, or nothing" >&2; exit 1; fi; \
	done

windows_analysis_vm: win_installers
	@echo "Installing Windows 11 23H2 analysis VM"; \
	set -e; \
	apt install wget genisoimage -y; \
	rm -rf /root/win11iso/; \
	mkdir /root/win11iso/; \
	test -f $(REPO_ROOT)/misc/iso/Win11_23H2_EnglishInternational_x64.iso || wget $(WIN_ISO_URL) -O $(REPO_ROOT)/misc/iso/Win11_23H2_EnglishInternational_x64.iso ; \
	# Checked before anything reads it: the mirror can replace the file \
	echo "$(WIN_ISO_SHA256)  $(REPO_ROOT)/misc/iso/Win11_23H2_EnglishInternational_x64.iso" | sha256sum -c -; \
	sudo mount -o loop,ro $(REPO_ROOT)/misc/iso/Win11_23H2_EnglishInternational_x64.iso /mnt; \
	sudo cp -r /mnt/* /root/win11iso/; \
	sudo umount /mnt; \
	cp $(REPO_ROOT)/misc/xen-vms/autounattend.xml /root/win11iso/; \
	# The verified installers ride on the media; the answer file installs \
	# from there and makes no download but Office's own (win_installers). \
	cp -r $(WIN_INSTALLERS) /root/win11iso/installers; \
	sed -i 's|<Name>carlos</Name>|<Name>$(ANALYSIS_VM_USER)</Name>|g' /root/win11iso/autounattend.xml; \
	sed -i 's|<DisplayName>carlos</DisplayName>|<DisplayName>$(ANALYSIS_VM_USER)</DisplayName>|g' /root/win11iso/autounattend.xml; \
	sed -i 's|<Username>carlos</Username>|<Username>$(ANALYSIS_VM_USER)</Username>|g' /root/win11iso/autounattend.xml; \
	sed -i "s|'carlos'|'$(ANALYSIS_VM_USER)'|g" /root/win11iso/autounattend.xml; \
	sed -i 's|<Value>malware</Value>|<Value>$(ANALYSIS_VM_PASS)</Value>|g' /root/win11iso/autounattend.xml; \
	sed -i "s|'malware'|'$(ANALYSIS_VM_PASS)'|g" /root/win11iso/autounattend.xml; \
	genisoimage -o $(REPO_ROOT)/misc/iso/Win11_modified.iso \
	  -b boot/etfsboot.com -no-emul-boot -boot-load-seg 0x07C0 -boot-load-size 8 \
	  -eltorito-alt-boot -e efi/microsoft/boot/efisys.bin -no-emul-boot \
	  -udf -J -joliet-long -allow-limited-size \
	  -V "WIN11_SEABIOS" \
	  /root/win11iso/
	# The guest's hardware identity: docs/architecture/guest-identity.md \
	MAC=$$(python3 $(XEN_IDENTITY) mac windows); \
	printf "%s\n" \
	"arch = 'x86_64'" \
	"name = 'windows_analysis'" \
	"maxmem = $(GUEST_MIB)" \
	"memory = $(GUEST_MIB)" \
	"vcpus = $(GUEST_VCPUS)" \
	"maxvcpus = $(GUEST_VCPUS)" \
	"builder = 'hvm'" \
	"boot = 'cd'" \
	"hap = 1" \
	"on_poweroff = 'destroy'" \
	"on_reboot = 'restart'" \
	"on_crash = 'destroy'" \
	"vnc = 1" \
	"vnclisten = '127.0.0.1'" \
	"vga = 'stdvga'" \
	$(if $(GPU_PCI),"pci = [ $(GPU_XL) ]") \
	"usb = 1" \
	"usbdevice = 'tablet'" \
	"audio = 1" \
	"viridian = 1" \
	"cpuid = 'host,hypervisor=0'" \
	"altp2m = 2" \
	"shadow_memory = 128" \
	"vif = [ 'type=ioemu,model=e1000,mac=$$MAC,bridge=xenbr0' ]" \
	"disk = [ 'phy:/dev/vg-root/windows,hda,w', 'file:$(REPO_ROOT)/misc/iso/Win11_modified.iso,hdc:cdrom,r' ]" > $(XEN_VMS)/windows.cfg; \
	python3 $(XEN_IDENTITY) xl-cfg $(GUEST_FIRMWARE) >> $(XEN_VMS)/windows.cfg; \
	sudo lvcreate -V 1T --thin -n windows vg-root/thinpool; \
	xl create $(XEN_VMS)/windows.cfg

modify_windows:
	@echo "VNC is on Dom0's loopback: ssh -L 5900:127.0.0.1:5900 root@dom0, connect to localhost:5900, tune the Windows installation, then run setup_hooks_windows"
	# vnclisten is 127.0.0.1 since 2026-11-03. It was 0.0.0.0 with no
	# password on a domain whose vif sits on the LAN uplink, so anyone on the
	# LAN had the console of the image every clone is snapshotted from.
	# The clone templates (misc/xen-vms/*_sandbox.cfg) were on loopback
	# already; this is the same pattern evasion-tests/rdtsc_vnc.sh documents.
	$(call GOLDEN_SIZE,windows)xl create $(call GOLDEN,windows)

modify_ubuntu:
	@echo "VNC is on Dom0's loopback: ssh -L 5900:127.0.0.1:5900 root@dom0, connect to localhost:5900, then tune the Ubuntu installation"
	$(call GOLDEN_SIZE,ubuntu)xl create $(call GOLDEN,ubuntu)

gen_firmware_vms:
	python3 $(XEN_IDENTITY) guest-files $(GUEST_FIRMWARE)


setup_hooks_windows:
	$(call GOLDEN_SIZE,windows)kpartx -a /dev/vg-root/windows; \
	mount -o ro /dev/mapper/vg--root-windows2 /mnt/; \
	cd $(REPO_ROOT); \
	# Every profile, the kernel's windows.json included, fetched over TLS: \
	# pdbconv's own fetch is cleartext http (review M-1) \
	python3 $(REPO_ROOT)/scripts/windows-symbol-profiles.py	--drakvuf $(REPO_ROOT)/drakvuf; \
	# .NET, from the same mounted image and after the profiles, which have \
	# the JIT compilers' entry (clrjit*.json): where the image's precompiled \
	# framework methods are, and the hook list every Windows job then gets \
	# with its own (profiles/dotnet-index.json, profiles/hooks-dotnet.txt). \
	# A few minutes: every native image under Windows/assembly is read. \
	# sandboxd's venv, for dnfile (make sandboxd). Not fatal: without the \
	# list a .NET sample is traced as it was before there was one. \
	$(REPO_ROOT)/.venv-sandboxd/bin/python $(REPO_ROOT)/scripts/dotnet-index.py --image /mnt --profiles $(REPO_ROOT)/profiles \
	    || echo "dotnet-index failed: no profiles/hooks-dotnet.txt, .NET framework calls are not hooked" >&2; \
	umount /mnt; \
	kpartx -d /dev/vg-root/windows; \
	lvcreate -s -kn -n windows_sandbox vg-root/windows; \
	# The guest's hardware identity: docs/architecture/guest-identity.md \
	MAC=$$(python3 $(XEN_IDENTITY) mac windows); \
	printf "%s\n" \
	"arch = 'x86_64'" \
	"name = 'windows_analysis_sandbox'" \
	"maxmem = $(GUEST_MIB)" \
	"memory = $(GUEST_MIB)" \
	"vcpus = $(GUEST_VCPUS)" \
	"maxvcpus = $(GUEST_VCPUS)" \
	"builder = 'hvm'" \
	"boot = 'dc'" \
	"hap = 1" \
	"on_poweroff = 'destroy'" \
	"on_reboot = 'restart'" \
	"on_crash = 'destroy'" \
	"vnc = 1" \
	"vnclisten = '127.0.0.1'" \
	"vga = 'stdvga'" \
	"usb = 1" \
	"usbdevice = 'tablet'" \
	"audio = 1" \
	"viridian = 1" \
	"cpuid = 'host,hypervisor=0'" \
	"altp2m = 2" \
	"shadow_memory = 128" \
	"vif = [ 'type=ioemu,model=e1000,mac=$$MAC,script=vif-openvswitch,bridge=xenbr1' ]" \
	"disk = [ 'phy:/dev/vg-root/windows_sandbox,hda,w' ]" > $(XEN_VMS)/windows_sandbox.cfg; \
	python3 $(XEN_IDENTITY) xl-cfg $(GUEST_FIRMWARE) >> $(XEN_VMS)/windows_sandbox.cfg; \
	xl create $(XEN_VMS)/windows_sandbox.cfg; \
	sleep 120; \
	INJECTION_PID=$$(vmi-process-list -d $$(xl domid windows_analysis_sandbox) -j $(REPO_ROOT)/profiles/windows.json \
	    | grep -Eo "\[\s*[0-9]+\]\s*explorer\.exe" | cut -d']' -f1 | grep -Eo "[0-9]+"); \
	echo "INJECTION_PID=$$INJECTION_PID"; \
	# Exactly one number, or stop: an empty match used to be sed-edited into \
	# sandboxd/config.py as `INJECTION_PID_WINDOWS = ` and the daemon no \
	# longer imported; several lines (two explorer.exe) is an anchor injector \
	# would silently attach to the wrong one of. Recorded in the untracked \
	# env file since 2026-11-03, not in the tracked config. \
	case "$$INJECTION_PID" in ''|*[!0-9]*) echo "explorer.exe not found exactly once in the process list (got '$$INJECTION_PID'); the anchor PID was NOT recorded" >&2; exit 1;; esac; \
	if grep -q '^SANDBOXD_INJECTION_PID_WINDOWS=' /etc/sandboxd/sandboxd.env; then sed -i "s/^SANDBOXD_INJECTION_PID_WINDOWS=.*/SANDBOXD_INJECTION_PID_WINDOWS=$$INJECTION_PID/" /etc/sandboxd/sandboxd.env; else echo "SANDBOXD_INJECTION_PID_WINDOWS=$$INJECTION_PID" >> /etc/sandboxd/sandboxd.env; fi; \
	# The network step's anchor, services.exe (2026-11-11): netsh needs an \
	# administrator token and explorer.exe, the sample's anchor, runs without \
	# one, so from it every clone kept DHCP and reached nothing. SYSTEM, and \
	# one per boot, so the same exactly-once check holds \
	# (stages.Config.netcfg_pids has the measurement). \
	NETCFG_PID=$$(vmi-process-list -d $$(xl domid windows_analysis_sandbox) -j $(REPO_ROOT)/profiles/windows.json \
	    | grep -Eo "\[\s*[0-9]+\]\s*services\.exe" | cut -d']' -f1 | grep -Eo "[0-9]+"); \
	echo "NETCFG_PID=$$NETCFG_PID"; \
	case "$$NETCFG_PID" in ''|*[!0-9]*) echo "services.exe not found exactly once in the process list (got '$$NETCFG_PID'); the network anchor PID was NOT recorded" >&2; exit 1;; esac; \
	if grep -q '^SANDBOXD_INJECTION_PID_WINDOWS_NETCFG=' /etc/sandboxd/sandboxd.env; then sed -i "s/^SANDBOXD_INJECTION_PID_WINDOWS_NETCFG=.*/SANDBOXD_INJECTION_PID_WINDOWS_NETCFG=$$NETCFG_PID/" /etc/sandboxd/sandboxd.env; else echo "SANDBOXD_INJECTION_PID_WINDOWS_NETCFG=$$NETCFG_PID" >> /etc/sandboxd/sandboxd.env; fi; \
	# The save is the operator's, by hand (decision 2026-11-03): this target \
	# used to run it here, two minutes after the domain came up, whether or \
	# not the desktop was settled. Let the guest run at least 20 minutes \
	# first: the saved state carries its uptime into every clone, and a \
	# machine that has been up for two minutes is one of the first things a \
	# sample checks. The PID above is the running explorer.exe, so the guest \
	# must not be restarted between now and the save. \
	echo "windows_analysis_sandbox is running with INJECTION_PID=$$INJECTION_PID and NETCFG_PID=$$NETCFG_PID recorded."; \
	echo "Leave it running for AT LEAST 20 MINUTES before saving: every clone restores with this uptime, and a two-minute uptime is a sandbox tell samples check. Do not restart the guest. Then, by hand:"; \
	echo "  xl save windows_analysis_sandbox $(REPO_ROOT)/state/windows_sandbox.bak $(XEN_VMS)/windows_sandbox.cfg"; \
	echo "  cp $(XEN_VMS)/windows_sandbox.cfg $(REPO_ROOT)/state/"

# The template of the analyses that ask for the display card, beside windows_sandbox and from
# the same golden image. After setup_hooks_windows, whose config it starts from.
setup_hooks_windows_gpu:
	GPU_VIDEO=$(GPU_VIDEO) $(REPO_ROOT)/scripts/windows-gpu-template.sh $(GPU_PCI)

setup_hooks_ubuntu:
	$(call GOLDEN_SIZE,ubuntu)set -e; \
	kpartx -a /dev/vg-root/ubuntu; \
	kpartx -a /dev/mapper/vg--root-ubuntu3; \
	vgchange -ay ubuntu-vg; \
	lvchange -ay ubuntu-vg/ubuntu-lv; \
	mount -o ro,noload /dev/mapper/ubuntu--vg-ubuntu--lv /mnt; \
	mount -o ro,noload /dev/mapper/vg--root-ubuntu2 /mnt/boot/; \
	cd $(REPO_ROOT)/drakvuf/dwarf2json; \
	go build; \
	./dwarf2json linux --system-map /mnt/boot/System.map-*-generic --elf /mnt/usr/lib/debug/boot/vmlinux-*-generic > $(REPO_ROOT)/profiles/linux.json; \
	umount /mnt/boot; \
	umount /mnt; \
	lvchange -an ubuntu-vg/ubuntu-lv; \
	vgchange -an ubuntu-vg; \
	kpartx -d /dev/mapper/vg--root-ubuntu3; \
	kpartx -d /dev/vg-root/ubuntu; \
	lvcreate -s -kn -n ubuntu_sandbox vg-root/ubuntu; \
	# The guest's hardware identity: docs/architecture/guest-identity.md \
	MAC=$$(python3 $(XEN_IDENTITY) mac ubuntu); \
	printf "%s\n" \
	"arch = 'x86_64'" \
	"name = 'ubuntu_analysis_sandbox'" \
	"maxmem = $(GUEST_MIB)" \
	"memory = $(GUEST_MIB)" \
	"vcpus = $(GUEST_VCPUS)" \
	"maxvcpus = $(GUEST_VCPUS)" \
	"builder = 'hvm'" \
	"boot = 'dc'" \
	"hap = 1" \
	"on_poweroff = 'destroy'" \
	"on_reboot = 'restart'" \
	"on_crash = 'destroy'" \
	"vnc = 1" \
	"vnclisten = '127.0.0.1'" \
	"vga = 'stdvga'" \
	"usb = 1" \
	"usbdevice = 'tablet'" \
	"audio = 1" \
	"viridian = 1" \
	"cpuid = 'host,hypervisor=0'" \
	"altp2m = 2" \
	"shadow_memory = 128" \
	"vif = [ 'type=ioemu,model=e1000,mac=$$MAC,script=vif-openvswitch,bridge=xenbr1' ]" \
	"disk = ['phy:/dev/vg-root/ubuntu_sandbox,hda,w' ]" \
		> $(XEN_VMS)/ubuntu_sandbox.cfg; \
	python3 $(XEN_IDENTITY) xl-cfg $(GUEST_FIRMWARE) >> $(XEN_VMS)/ubuntu_sandbox.cfg; \
	xl create $(XEN_VMS)/ubuntu_sandbox.cfg; \
	# PID 1 by design (systemd); written to the env file like Windows's, \
	# not sed-edited into sandboxd/config.py (2026-11-03). \
	if grep -q '^SANDBOXD_INJECTION_PID_UBUNTU=' /etc/sandboxd/sandboxd.env; then sed -i "s/^SANDBOXD_INJECTION_PID_UBUNTU=.*/SANDBOXD_INJECTION_PID_UBUNTU=1/" /etc/sandboxd/sandboxd.env; else echo "SANDBOXD_INJECTION_PID_UBUNTU=1" >> /etc/sandboxd/sandboxd.env; fi; \
	# The save is the operator's, by hand (decision 2026-11-03): this target \
	# used to sleep 120 s and save whatever state the guest was in by then. \
	# Let the guest run at least 20 minutes first: the saved state carries \
	# its uptime into every clone, and a two-minute uptime is a sandbox tell. \
	# Ubuntu anchors on PID 1, so nothing else needs the domain running. \
	echo "ubuntu_analysis_sandbox is running."; \
	echo "Leave it running for AT LEAST 20 MINUTES before saving: every clone restores with this uptime, and a two-minute uptime is a sandbox tell samples check. Then, by hand:"; \
	echo "  xl save ubuntu_analysis_sandbox $(REPO_ROOT)/state/ubuntu_sandbox.bak $(XEN_VMS)/ubuntu_sandbox.cfg"; \
	echo "  cp $(XEN_VMS)/ubuntu_sandbox.cfg $(REPO_ROOT)/state/"
