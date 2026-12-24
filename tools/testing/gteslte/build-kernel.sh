#!/bin/bash
# Build the kernel outside the ROM tree.
# usage: CLANG=<clang-r383902b1 dir> GCC=<arm-eabi-4.8 dir> build-kernel.sh <output dir> [defconfig]
# defconfig: lineage-gteslte-a12_defconfig (default)
set -eu
SRC=$(readlink -f "$(dirname "$0")/../../.."); mkdir -p "$1"; OUT=$(readlink -f "$1"); CFG=${2:-lineage-gteslte-a12_defconfig}
: "${CLANG:?directory of clang-r383902b1}" "${GCC:?directory of arm-eabi-4.8}"
F=(-C "$SRC" O="$OUT" ARCH=arm CROSS_COMPILE="$GCC/bin/arm-eabi-" CC="$CLANG/bin/clang"
   CLANG_TRIPLE=arm-linux-gnueabi- HOSTCC="$CLANG/bin/clang" KCFLAGS=-Wno-error
   HOSTCFLAGS="-fuse-ld=lld -std=gnu89 -fcommon -Wno-error"
   HOSTLDFLAGS="-L/usr/lib/x86_64-linux-gnu -L/usr/lib64 -fuse-ld=lld")
make "${F[@]}" "$CFG"
make "${F[@]}" -j"$(nproc)" zImage dtbs
