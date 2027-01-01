HOST_TARGETS := btf-probe check-btf check-snapshot check-offline
ifneq ($(filter-out $(HOST_TARGETS) clean,$(or $(MAKECMDGOALS),all)),)
ifndef TARGET_COMPILE
$(error TARGET_COMPILE is required, for example aarch64-none-elf-)
endif
endif

KP_DIR ?= ../KernelPatch
CC := $(TARGET_COMPILE)gcc

# This layout follows the official KernelPatch KPM examples. KP_DIR must point
# at a checked-out KernelPatch tree with the matching KPM headers and runtime.
INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS ?= -O2
# Keep the ARM64 kernel ABI even with caller-supplied optimization flags.
# The loader has no userspace stack canary, GOT or atomic runtime.
KPM_CFLAGS := -ffreestanding -fno-pic -fno-pie -fno-stack-protector \
              -fno-asynchronous-unwind-tables -fno-unwind-tables \
              -mgeneral-regs-only -ffixed-x18 -mno-outline-atomics
# The static userspace test could otherwise satisfy an accidental libc or
# compiler runtime import that the device's KPM loader cannot resolve.
KPM_IMPORTS := compat_copy_to_user compat_strncpy_from_user has_syscall_wrapper \
               hook_compat_syscalln hook_syscalln hook_unwrap_remove hook_wrap \
               kallsyms_lookup_name kver printk unhook_compat_syscalln unhook_syscalln
CPPFLAGS ?=
OBJS := fxg_kpm.o
OUTPUT := FX-Protext.kpm
TARGETS_OUTPUT := FX-Protext-targets.kpm
RMT_OUTPUT := FX-Protext-rmt.kpm
UNIVERSAL_OUTPUT := FX-Protext-universal.kpm
HYBRID_OUTPUT := FX-Protext-hybrid.kpm
DIRECT_OUTPUT := FX-Protext-direct.kpm
EXACT_OUTPUT := FX-Protext-exact.kpm
HOSTCC ?= cc
HOST_CFLAGS ?= -O2 -Wall -Wextra -Werror
# clang emits the KPM_* info globals in the reverse of the order gcc used for
# 1.0.0 .. 1.0.6, and some managers resolve version= with a scan that depends on
# the shipped layout. Reordering the NUL separated section is a pure permutation.
PYTHON ?= python3
KPM_INFO_NORMALIZE := $(PYTHON) ../tests/kpm_info_normalize.py
LIBBPF_LIBS ?= -lbpf
BTF_PROBE := ../.scratch/kpm-btf-probe

DYNAMIC_TESTS := check-universal check-hybrid check-direct check-exact
SMOKE_TESTS := check-full check-targets check-rmt $(DYNAMIC_TESTS)
.PHONY: all exact direct original boot-targets rmt universal hybrid check $(SMOKE_TESTS) check-rm check-replay $(HOST_TARGETS) clean

all: exact

exact: $(EXACT_OUTPUT)

direct: $(DIRECT_OUTPUT)

original: $(OUTPUT)

boot-targets: $(TARGETS_OUTPUT)

rmt: $(RMT_OUTPUT)

universal: $(UNIVERSAL_OUTPUT)

hybrid: $(HYBRID_OUTPUT)

# Independent host tools: no SDK, device, or libbpf dependency in the KPM.
btf-probe: $(BTF_PROBE)

$(BTF_PROBE): btf_probe.c btf_schema.h Makefile
	mkdir -p ../.scratch
	$(HOSTCC) $(HOST_CFLAGS) $(HOST_CPPFLAGS) $< $(LIBBPF_LIBS) -o $@

check-btf: $(BTF_PROBE) ../tests/kpm_btf_merge.c
	$(HOSTCC) $(HOST_CFLAGS) $(HOST_CPPFLAGS) ../tests/kpm_btf_merge.c $(LIBBPF_LIBS) -o ../.scratch/kpm-btf-merge
	sh ../tests/kpm_btf.sh "$<" ../.scratch/kpm-btf-merge

check-snapshot:
	sh ../tests/kpm_rmt_snapshot.sh
	sh ../tests/kpm_load_snapshot.sh

check-offline: check-btf check-snapshot

# Optional bridge between the host BTF checks and the ARM64 userspace mocks.
check-replay: $(BTF_PROBE) check-rmt
	sh ../tests/kpm_rmt_replay.sh

$(OUTPUT): $(OBJS)
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(TARGETS_OUTPUT): fxg_boot_targets.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(RMT_OUTPUT): fxg_rmt.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(UNIVERSAL_OUTPUT): fxg_universal.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(HYBRID_OUTPUT): fxg_hybrid.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(DIRECT_OUTPUT): fxg_direct.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

$(EXACT_OUTPUT): fxg_exact.o
	$(CC) -r -o $@ $^
	@$(KPM_INFO_NORMALIZE) $@

fxg_exact.o: fxg_kpm.c fxg_exact_rm.h fxg_hybrid.h fxg_rmt.h fxg_vfs_trunc.h fxg_btf.h btf_schema.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_DIRECT -DFXG_EXACT_RM -c -o $@ $<

fxg_direct.o: fxg_kpm.c fxg_hybrid.h fxg_rmt.h fxg_vfs_trunc.h fxg_btf.h btf_schema.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_DIRECT -c -o $@ $<

fxg_hybrid.o: fxg_kpm.c fxg_hybrid.h fxg_rmt.h fxg_vfs_trunc.h fxg_btf.h btf_schema.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_HYBRID -c -o $@ $<

fxg_universal.o: fxg_kpm.c fxg_rmt.h fxg_vfs_trunc.h fxg_btf.h btf_schema.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_UNIVERSAL -c -o $@ $<

fxg_rmt.o: fxg_kpm.c fxg_rmt.h fxg_vfs_trunc.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_RMT_PROFILE -c -o $@ $<

fxg_boot_targets.o: fxg_kpm.c fxg_vfs_trunc.h Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -DFXG_BOOT_TARGETS -c -o $@ $<

$(OBJS): fxg_kpm.c Makefile
	$(CC) $(CFLAGS) $(CPPFLAGS) $(KPM_CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

# Link the actual relocatable KPM to userspace mocks, never a live kernel.
check: check-exact check-direct check-full check-targets check-rmt
check-full: $(OUTPUT)
check-targets: $(TARGETS_OUTPUT)
check-rmt: $(RMT_OUTPUT)
check-universal: $(UNIVERSAL_OUTPUT)
check-hybrid: $(HYBRID_OUTPUT)
check-direct: $(DIRECT_OUTPUT)
check-direct: ROUTING_FLAGS := -DTEST_DIRECT
check-exact: $(EXACT_OUTPUT) check-rm
check-exact: ROUTING_FLAGS := -DTEST_DIRECT -DTEST_EXACT_RM
check-hybrid: ROUTING_FLAGS := -DTEST_HYBRID
SMOKE_CC = $(CC) -O2 -Wall -Wextra -Werror -static -no-pie $(INCLUDE_FLAGS) -Wl,-T,../tests/kpm_smoke.lds
check-rm: $(EXACT_OUTPUT)
	mkdir -p ../.scratch
	$(SMOKE_CC) ../tests/kpm_rm_smoke.c $< -o ../.scratch/$<.rm
	qemu-aarch64 ../.scratch/$<.rm

$(SMOKE_TESTS):
	mkdir -p ../.scratch
	LC_ALL=C $(TARGET_COMPILE)strings -e s $< | grep -m1 '^name=' | grep -Fx 'name=$(basename $(OUTPUT))'
	$(TARGET_COMPILE)nm -u --format=posix $< > ../.scratch/$<.imports
	awk -v allowed=" $(KPM_IMPORTS) " \
		'!index(allowed, " " $$1 " ") { print "Unexpected KPM import:", $$1; fail=1 } END { exit fail }' \
		../.scratch/$<.imports
	$(SMOKE_CC) $(if $(filter $(DYNAMIC_TESTS),$@),-DTEST_UNIVERSAL) $(ROUTING_FLAGS) \
		../tests/$(if $(filter check-rmt $(DYNAMIC_TESTS),$@),kpm_rmt_smoke,kpm_smoke).c $< -o ../.scratch/$<.smoke
	$(if $(ROUTING_FLAGS),$(SMOKE_CC) $(ROUTING_FLAGS) ../tests/kpm_smoke.c $< -o ../.scratch/$<.standard)
	$(if $(ROUTING_FLAGS),qemu-aarch64 ../.scratch/$<.standard)
	$(if $(filter $(DYNAMIC_TESTS),$@),sh ../tests/kpm_universal.sh ../.scratch/$<.smoke,qemu-aarch64 ../.scratch/$<.smoke $(if $(filter check-targets,$@),boot-targets))

clean:
	rm -f fxg_exact.o $(EXACT_OUTPUT)
	rm -f fxg_direct.o $(DIRECT_OUTPUT)
	rm -f fxg_hybrid.o $(HYBRID_OUTPUT)
	rm -f fxg_universal.o $(UNIVERSAL_OUTPUT)
	rm -f $(OBJS) $(OUTPUT) fxg_boot_targets.o $(TARGETS_OUTPUT) fxg_rmt.o $(RMT_OUTPUT)
	rm -f $(BTF_PROBE) ../.scratch/kpm-btf-merge
