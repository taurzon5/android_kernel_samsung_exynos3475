# Claude's full summary: LineageOS 19.1 (Android 12) for the SM-T377W

All of this work was done by Claude (Anthropic's AI model, in Claude Code), from 27 October to 24 December 2026.
taurzon5 set the goals, made the choices marked "user", and provided and tested on the tablet.

It covers the kernel (`lineage-19.1`), both device trees (`lineage-19.1`) and the patches to other projects. It builds on
the Android 11 port. That part has its own full summary in the 18.1 branches, with the hardware fixes, the overclock and
the security work, which all apply here too.

## State

- An earlier Android 12 build, with another kernel, booted on the tablet on 30 October 2026.
- **This version has never been built into a ROM.** The first build stopped at 48% on a kernel header step, which is fixed. The
  second was stopped to free disk space.
- The new kernel interfaces were tested on the tablet under Android 11, with test programs written for them. The code was
  reviewed and cleaned up afterwards, and has not been run in this form.
- Never compiled: the camera patches to `frameworks/av` and `frameworks/base`. Never tested: the app freezer.

## Timeline

| Date (2026) | What happened |
|---|---|
| 27-28 Oct | Research. LineageOS says kernels this old cannot run Android 12, but others had done it |
| 29 Oct | First kernel: Samsung's drivers moved onto acroreiser's 3.10 kernel |
| 30-31 Oct | Android 12 boots. Wi-Fi, Bluetooth, sound, modem, sensors, speed work |
| 1 Nov | Moved to Android 11 for a more stable base |
| 23 Nov | New kernel: the Android 12 features go into the tested Samsung kernel (user) |
| 23-29 Nov | eBPF, cgroup2, 64-bit binder, PSI, JIT, FUSE passthrough |
| 9-10 Dec | USB for adb, TCP statistics, binder fixes, app freezer, memory reclaim, larger FUSE requests, profiling support, ROM patches |
| 11 Dec | ROM work paused: not enough disk space |
| 24 Dec | Review, clean-up, split into branches |

## Problems and how they were solved

**First boot (October).** The device nodes for the GPU had the wrong rights, because Android 12 reads its rules from another
place. The graphics, power and light services had to match the new interfaces. adb needs asynchronous USB transfers,
which Samsung's kernel lacked. A rescue feature wiped the data partition after several failed starts.

**The eBPF compiler crashed at boot.** Bit rotation by zero is undefined in C, and clang compiled it to something else than GCC. Fixed in
the shared header. All 312 kernel tests pass, all of them compiled to machine code.

**Boot loop with memory pressure tracking.** It queued work before this old kernel has its work queues.

**A read-only eBPF map could be written.** The check looked at the wrong property. Found by a test program.

**lmkd used a full CPU core.** The kernel's kill reports returned the wrong value when empty.

**adb could not be restarted.** Cancelled USB transfers were never released.

**Wrong call stacks in the profiler.** The kernel counted copied bytes the wrong way round.

**Found in the final review.** Possible crashes when USB is unplugged during a transfer and when an eBPF program is closed while
it loads, a possible deadlock between traffic filters, overflows in PSI for long windows, and missing credit to acroreiser.

## Decisions

| Question | Choice | Why |
|---|---|---|
| Base of the kernel | Samsung's tree with the features ported in (user) | Keeps the tested Android 11 kernel and its drivers |
| Source of the eBPF code | acroreiser's 3.10 backport, then extended | It exists for the same kernel version and CPU type |
| cgroup2 | A small version without controllers | Enough for what Android uses. A full port means rewriting the core |
| eBPF programs on groups | Only on the top group | Android only attaches them there |
| Kernel version | Reported as it is | The needed features are really there |
| Tracing and device map types of eBPF | Left out | Android 12 does not need them here |
| Unprivileged eBPF | Allowed, as in Linux at the time | Android's own rules limit it. There is an option to turn it off |
| Camera | Restore the old camera interface in Android | The stock camera library only speaks the old one |
| Privacy dot | Off | It forces every frame through the GPU. Remove `config_enablePrivacyDot` from the overlay to get it back |
| ART's file readahead | Off | Up to 100 MB per app start on slow storage |
| Overclock | Optional, **off by default** (user) | Unstable |
| App freezer | Included, test later (user) | |

**Tried and dropped:** a newer LZ4 (no gain on this CPU), a rework of the GPU's buffer mapping (below 0.05% of CPU time), larger FUSE
readahead (the storage is the limit).

## Test results (earlier builds, on the tablet under Android 11)

| Test | Result |
|---|---|
| eBPF, cgroup2 and socket filters | 109 of 109 |
| Kernel eBPF self-test | 312 of 312, all with the JIT |
| FUSE passthrough and large requests | 97 of 97 |
| Profiling and tracing | 37 of 37 |
| `/sdcard` reads with larger requests | 6-9% faster |
| Memory reclaim on a cached Settings app | 34 MB down to 6 MB |
| Reboot, network, app stress and camera suite | Clean on each feature build that ran it. The camera step sometimes needed a retry |

## Every change

### Kernel: on top of the Android 11 kernel

- ARM: add 8-byte get_user()
- binder: port the Android 12 binder interfaces
- net: sock_diag: add socket cookies, destroy events and INET_DIAG_MARK
- cgroup: add a cgroup2 compatibility hierarchy with cgroup.freeze
- bpf: add eBPF for Android 12
- sched: add pressure stall information with triggers
- lowmemorykiller: report kills in /proc/lowmemorykiller
- usb: gadget: f_fs: add AIO support
- tcp: add byte and segment counters to tcp_info
- fuse: add passthrough (Android V2 ABI)
- fuse: negotiate max_pages per request (FUSE_MAX_PAGES)
- sched: build without FAIR_GROUP_SCHED
- mm: add per-process reclaim (/proc/&lt;pid>/reclaim)
- kbuild: create the O= output directory if it does not exist
- perf: fix the size of partial user stack copies
- ARM: perf: add user register and stack dump support
- timekeeping: add lock-free fast clocks and mono/boot trace clocks
- perf: add per-event clockid and PERF_FLAG_FD_CLOEXEC
- sched: add the sched_waking tracepoint
- ARM: configs: add lineage-gteslte-a12_defconfig

### Common device tree: on top of Android 11

- BoardConfig: 64-bit binder ABI for Android 12
- BoardConfig: path of the clang version the kernel needs
- Keep SurfaceFlinger on all CPUs
- overlay: Wi-Fi settings as a runtime overlay
- light: use the AIDL service
- sepolicy: adapt the property rules to Android 12
- props: enable FUSE passthrough
- props: turn off ART's whole-file readahead

### gteslte device tree: on top of Android 11

- BoardConfig: use the Android 12 kernel config
- manifest: drop the HIDL light HAL
- Use the AOSP Camera2 app
- overlay: turn off the wallpaper dimming
- Use the Lineage mini tablet product
- overlay: Android 12 Quick Settings tiles, no privacy dot

### Patches to other projects

- `art`: memfd: honour TARGET_HAS_MEMFD_BACKPORT
- `external_perfetto`: memfd: honour TARGET_HAS_MEMFD_BACKPORT
- `frameworks_av`: cameraservice: restore camera HAL1 support
- `frameworks_base`: SystemUI: cap ImageWallpaper surface at 1.1x the display's long side
- `frameworks_base`: camera2: restore the legacy shim for HAL1 cameras
- `hardware_broadcom_wlan`: bcmdhd wifi_hal: nl80211 vendor group optional
- `hardware_interfaces`: gnss: 1.0 default HAL: lock the callback interfaces
- `hardware_interfaces`: hwc2on1adapter: report only real geometry changes to HWC1
- `hardware_lineage_interfaces`: camera legacy: include fcntl.h for F_DUPFD_CLOEXEC
- `hardware_samsung_slsi_exynos`: libfimg5x: -Wno-error for A12 clang
- `hardware_samsung_slsi_exynos`: libhwc: dynamic recomposition off by default (debug.hwc.dynamic_recomp), debug.hwc.debug mask property
- `hardware_samsung_slsi_exynos`: skip the source libhwjpeg when TARGET_USES_STOCK_LIBHWJPEG is set
- `hardware_samsung_slsi_exynos`: libhwc: reuse a static framebuffer target, optional third DMA overlay
- `hardware_samsung_slsi_exynos3475`: mobicore: do not build rootpa
- `system_core`: init: turn off swap files before unmounting /data

## What is left

1. Build the ROM and fix what breaks, starting with the camera patches.
2. Boot it, then test the hardware, the app freezer and FUSE passthrough.

## How the branches are organised

`fix/*`, `feature/*`, `config/*` and `security/*` hold one topic each, based on Lost-Entrepreneur439's
`lineage-17.1`, so that they can be taken separately. Topics that need others are stacked on them, and
`feature/android-12-*` in the device trees starts from the Android 11 branch. The `lineage-18.1` and `lineage-19.1` branches are all topics
together. The split was checked by comparing the sum of the parts with the original code.

## Credits

[Lost-Entrepreneur439](https://github.com/Lost-Entrepreneur439) and [Exynos3475](https://github.com/Exynos3475) for
the trees this is based on, [acroreiser](https://github.com/acroreiser/android_kernel_lenovo_a6010) for the eBPF backport (other
ports also credit rootfan with the first one for 3.x kernels), LineageOS and AOSP, and the authors of the backported
commits, who are kept as their authors.
