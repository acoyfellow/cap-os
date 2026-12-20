#!/bin/sh
# Reproducible build of both kernels + the cap_gate leaf (zig 0.16.0).
set -eu
cd "$(dirname "$0")"
mkdir -p build
zig build-exe zig/kernel.zig -target wasm32-freestanding -O ReleaseSmall -fno-entry -rdynamic -femit-bin=build/kernel-zig.wasm
rm -f build/kernel-zig.wasm.o
zig cc -target wasm32-freestanding -Oz -nostdlib -Wl,--no-entry -Wl,--export-dynamic -Wall -Wextra -o build/kernel-c.wasm c-zerolang/kernel.c
# cap_gate: assemble and compare against the committed hex
zig cc -target x86_64-linux-none -c zero/cap_gate.s -o /tmp/cap_gate.o
zig objcopy -O binary -j .text /tmp/cap_gate.o /tmp/cap_gate.bin
want=$(grep -v '^;' zero/cap_gate.hex | tr -s ' \n' ' ' | sed 's/^ //; s/ $//')
got=$(od -An -tx1 -v /tmp/cap_gate.bin | tr -s ' \n' ' ' | sed 's/^ //; s/ $//')
[ "$want" = "$got" ] || { echo "cap_gate.hex does not match cap_gate.s" >&2; exit 1; }
# cap_gate_arm64: assemble and compare against the committed hex
zig cc -target aarch64-linux-none -c zero/cap_gate_arm64.s -o /tmp/cap_gate_arm64.o
zig objcopy -O binary -j .text /tmp/cap_gate_arm64.o /tmp/cap_gate_arm64.bin
want64=$(grep -v '^;' zero/cap_gate_arm64.hex | tr -s ' \n' ' ' | sed 's/^ //; s/ $//')
got64=$(od -An -tx1 -v /tmp/cap_gate_arm64.bin | tr -s ' \n' ' ' | sed 's/^ //; s/ $//')
[ "$want64" = "$got64" ] || { echo "cap_gate_arm64.hex does not match cap_gate_arm64.s" >&2; exit 1; }
ls -l build/*.wasm
