#!/bin/bash
# Build the static ARM test programs into tools/testing/gteslte/out.
# usage: build-tests.sh <LineageOS 18.1 tree>   (uses its clang, bionic headers and NDK r21 libc)
set -u
R=$(readlink -f "${1:?LineageOS 18.1 tree}"); D=$(readlink -f "$(dirname "$0")"); mkdir -p "$D/out"
C=$R/prebuilts/clang/host/linux-x86/clang-r383902b1; N=$R/prebuilts/ndk/r21/platforms/android-28/arch-arm/usr/lib
B=$R/bionic/libc; fail=0
for f in "$D"/*.c; do n=$(basename "$f" .c)
  "$C/bin/clang" --target=armv7a-linux-androideabi28 -march=armv7-a -mthumb -O2 -static -nostdlib -nostdinc \
    -isystem "$B/include" -isystem "$B/kernel/uapi" -isystem "$B/kernel/uapi/asm-arm" -isystem "$B/kernel/android/uapi" \
    -isystem "$C/lib64/clang/11.0.2/include" -D__ANDROID_API__=28 $([ "$n" = ofdtest ] && echo -D_FILE_OFFSET_BITS=64) \
    -fuse-ld=lld -pthread -o "$D/out/$n" "$f" "$N/crtbegin_static.o" -L"$N" -Wl,--start-group -lc -lm \
    "$R/prebuilts/gcc/linux-x86/arm/arm-linux-androideabi-4.9/lib/gcc/arm-linux-androideabi/4.9.x/armv7-a/thumb/libgcc.a" \
    -Wl,--end-group "$N/crtend_android.o" && echo "ok $n" || { echo "FAILED $n"; fail=1; }
done
exit $fail
