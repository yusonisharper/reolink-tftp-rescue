#!/bin/bash
# Build the generic rescue blobs (run in WSL). Each architecture is linked at two bases; the words that
# differ by exactly the base delta are the absolute addresses the injector relocates (everything else
# must be position independent). Output: blob_arm32.bin/.rel, blob_arm64.bin/.rel, then embeds them
# into reolink_rescue_inject.py.
set -euo pipefail
cd "$(dirname "$0")"
COMMON="-Os -ffreestanding -fno-builtin -nostdlib -fno-pic -fno-pie -fno-stack-protector
        -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-jump-tables -Wall -Wextra -Werror"
A32="arm-linux-gnueabihf-"
A64="aarch64-linux-gnu-"
build() {   # arch prefix cflags
	local ARCH=$1 P=$2 CF=$3
	${P}gcc $COMMON $CF -c rescue_generic.c -o build/rescue_$ARCH.o
	for B in 0x0 0x10000000; do
		${P}ld -nostdlib -T rescue_generic.ld --defsym BASE=$B build/rescue_$ARCH.o -o build/rescue_${ARCH}_$B.elf
		${P}objcopy -O binary build/rescue_${ARCH}_$B.elf build/rescue_${ARCH}_$B.bin
	done
	${P}objdump -d build/rescue_${ARCH}_0x0.elf > build/rescue_$ARCH.dis
	# no FPU/NEON/SIMD, no undefined symbols, entry first
	if grep -E '\s(v[a-z0-9.]+|vld|vst|vmov|vpush|vpop|vmrs|vmsr|fmov|ldr\s+q|str\s+q|ldp\s+q|stp\s+q|movi|dup|ins)\s' build/rescue_$ARCH.dis; then
		echo "FP/SIMD instruction in $ARCH blob"; exit 1; fi
	[ "$(${P}nm build/rescue_${ARCH}_0x0.elf | grep -c ' U ')" = 0 ]
	[ "$(${P}nm build/rescue_${ARCH}_0x0.elf | grep ' T rescue_entry' | cut -d' ' -f1 | sed 's/^0*//')" = "" ]
	python3 mkreloc.py build/rescue_${ARCH}_0x0.bin build/rescue_${ARCH}_0x10000000.bin 0x10000000 $ARCH \
		build/rescue_${ARCH}_0x0.elf blob_$ARCH
}
mkdir -p build
build arm32 $A32 "-marm -march=armv7-a -mtune=cortex-a9 -mfloat-abi=soft -mno-unaligned-access -mword-relocations -ffixed-r9"
build arm64 $A64 "-mcmodel=tiny -mstrict-align -mgeneral-regs-only -ffixed-x18 -mno-outline-atomics"
python3 embed_blobs.py
