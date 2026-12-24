# Claude's full summary: LineageOS 18.1 (Android 11) for the SM-T377W

All of this work was done by Claude (Anthropic's AI model, in Claude Code), from 27 October to 24 December 2026.
taurzon5 set the goals, made the choices marked "user", and provided and tested on the tablet.

It covers the kernel (`lineage-18.1`), both device trees (`lineage-18.1`) and the patches to other projects.
Contents: state, timeline, problems and how they were solved, decisions, test results, every change, credits.

## State

- An earlier build of this work ran on one SM-T377W.
- **The code in these branches was reviewed and cleaned up afterwards. The kernel compiles, but this version has not been
  built into a ROM or run on the tablet.**
- Works: display, touch, GPU, Wi-Fi 2.4 and 5 GHz, Bluetooth, speaker, rear camera (5 MP), LTE data, SMS, GPS,
  accelerometer, grip sensors, hardware H.264 (1080p), MPEG-4 and VP8, Widevine L1, SELinux enforcing.
- Does not work: voice calls, WPA3-only Wi-Fi (firmware), hardware HEVC and VP9.
- Not tested: headphone jack, vibration, microSD, USB OTG, front camera photos, video recording, Bluetooth audio.

**Voice calls:** the network needs VoLTE. The modem reports IMS as off, and the stock ROM marks the tablet as unable to
make calls. Do not rely on this tablet for emergency calls.

## Timeline

| Date (2026) | What happened |
|---|---|
| 27-28 Oct | Research: earlier ports to old Exynos and 3.10 devices |
| 29-31 Oct | Work started on Android 12. It booted on 30 October (see the 19.1 summary). Wi-Fi, Bluetooth, sound, sensors and first speed work |
| 1-2 Nov | Moved to Android 11 for a more stable base. Rear camera fixed, SELinux enforcing |
| 3 Nov | Crash hunt under full load: the overclock and thermal throttling |
| 4-16 Nov | Security backports in 17 tested batches, and the memory corruption hunt |
| 17-22 Nov | clang build, background app limits, FUSE and shade speed work, final ROMs b23 to b27 |
| 23 Nov - 10 Dec | Android 12 kernel features, tested on this Android 11 ROM |
| 23-24 Dec | VoLTE check, review, clean-up, split into branches |

## Problems and how they were solved

**Wi-Fi and Bluetooth dead.** The tree shipped the firmware of the On5, J1 and J2 phones. The chip rejected its settings file.
Replaced with the files of the SM-T377W stock ROM.

**Random crashes and file system errors.** The bootloader gives a 2 MB area to the secure world's log, and the kernel
gave the same memory to programs. A scanner that searched RAM for the log's pattern found it. The area is now reserved.

**The overclock.** The first version set the CPU to 1495 MHz, the GPU to 933 MHz and the memory to 728 MHz. Under full load
the tablet corrupted memory within minutes. Tests with one part overclocked at a time pointed at the CPU: 1495 MHz alone
failed within about 3 minutes, while the memory and the GPU overclock each ran clean for about 20 minutes. The errors were single flipped bits in
instructions, and the voltage was already at the limit. 1404 MHz with more voltage passed 25 stress cycles and a 100
minute soak, on one tablet. Even higher steps had frozen (1599 MHz) or rebooted (1547 MHz) it. **The overclock is now an
option that is off by default, and 1495 MHz can no longer be selected.**

**No thermal throttling.** The temperature table used CPU speeds that do not exist, so it was never connected. With valid speeds
it works: the original version was checked with simulated temperatures on the tablet.

**Green rear camera photos.** The first frame after a capture starts is cut short, and the hardware then stops writing. The
kernel now restarts the transfer. Separately, the stock camera library leaks threads and device nodes unless it is
released before it is closed.

**SELinux could not be switched on.** Samsung's kernel only accepted the value 3, and Android writes 1.

**Touch dead for seconds after wake.** The driver waited for a signal only Samsung's software sends. It now follows the display.

**Wi-Fi did not reconnect with the screen off.** Both the kernel driver and Android's Wi-Fi settings had scheduled scanning off.

**The GPS service kept crashing.** The modem library rejected it because of its path, and it leaked files until it stopped.

**Background apps competed with the open app.** The kernel refused to let Android move apps between groups, and CPU groups shrank
to one core whenever cores went to sleep.

**Slow notification shade.** The display hardware has three layers and cannot scale. The wallpaper zoom, the privacy dot and static
layers that were redrawn every frame pushed the work to the GPU. Fixed in the overlays, the composer and SystemUI.

**Mistakes made on the way.** Three security backports had been withdrawn by Linux itself, which was not checked at first. They are
reverted here. A debug logger once kept the CPU at full speed by itself. The debug logger also could run commands as
root; it was removed before this release.

## Decisions

| Question | Choice | Why |
|---|---|---|
| Overclock | Optional, **off by default** (user) | Unstable, see above |
| Compiler | clang 11 with GNU as and ld (user) | Kernels built with GCC 4.9 did not start. clang 11 is what Android 11 ships |
| Timer frequency | 200 Hz | 300 Hz made app launches 5-10% slower. The option is there |
| `ro.config.low_ram` | Off | Relaunches took about 500 ms with it and 220 ms without |
| I/O scheduler | CFQ | Cold launches under background I/O 37% faster than with noop |
| Swap | zram plus a 1 GB file behind zswap | Every one of 12 test apps stayed in memory. 512 MB lost 1-3 per round |
| CPU, memory and I/O groups | On (user) | Holds background apps back, at 10-15% lower write speed with sync |
| System call auditing | Off | A system call takes 208 ns instead of 480. SELinux messages still work |
| RT group scheduling | Off | It stopped SurfaceFlinger and Bluetooth from getting real-time priority |
| NFC | Off | The tablet has none |
| Animation speed | Unchanged (user) | |
| CPU share for background apps | Not used | The open app got stuck in the background group |
| Auto-brightness | Off by default | There is no light sensor |
| Debug checks in the kernel | Left out of these branches | They were kept in the test builds to catch the crashes |

**Tried and dropped, no measurable gain:** GLES instead of Skia composition, a higher memory clock floor, a constant CPU boost,
larger readahead, discard mounts, and an idle governor change (2.6 +- 2.3 points fewer slow frames).

## Test results (earlier builds, on the tablet)

- Every security batch: boot loops, network, app stress and camera tests before the next one
- 60 app open and close cycles over about 100 minutes without kernel errors
- Futex tests 39 of 39, memfd sealing 23 of 23
- Touch works 0.75 s after waking from 12 minutes of deep sleep
- Slow frames when opening the shade: 53% before the GPU touch boost, 34-40% after (at 933 MHz)

## Every change

### Kernel: 534 security and stability backports

In `security/upstream-backports`. Sources: Android's 3.10 kernel, and the 3.16, 4.4 and newer stable kernels. Candidates came
from three passes: fixes that name a commit this kernel has, commit messages that name a CVE, and a public CVE table. The messages name 66 CVEs.
Most apply to networking, file systems, USB, sound, terminals and memory management. It is not a complete audit. Known gaps
include CVE-2015-1350, which needs changes in every file system.

### Kernel: device fixes, features and configuration

- sec_log: reserve the TIMA log region even without TIMA log support
- mnt: free the per-mount data and the mount id only once on error paths
- sdcardfs: don't return from OVERRIDE_CRED() with references held
- mm: swap: get rid of livelock in swapin readahead
- ptrace: give the remaining callers an explicit credential mode
- mm: shmem: honour MFD_ALLOW_SEALING in memfd_create()
- cpuset: restore requested CPUs after CPU hotplug
- blkcg: skip the root blkg by blkcg in __blk_queue_next_rl()
- hwrng: exyswd: report which secure monitor call fails
- hwrng: exyswd: report "not ready" instead of EFAULT before the secure OS runs
- hwrng: exyswd: do not write past a buffer that is not a multiple of 8 bytes
- lpass: ignore repeated PLL enable/disable requests
- zinitix: power the touch controller with the display
- fimc-is: re-arm FLite output DMA after a lost frame end on large frames
- selinux: honour setenforce 1
- bcmdhd: enable cfg80211 scheduled scan (firmware PNO)
- inotify: don't dereference an empty canonical path
- fuse: only resolve the canonical path when the daemon returned one
- HID: debug: don't loop forever on a zero-length read
- kbuild: clang: allow CLANG_TRIPLE to override the clang target
- ARM: clang: only pass gcc-specific code generation flags to gcc
- gud, dm-verity: also use ".arch_extension sec" when building with clang
- ARM: compressed: only pass -mno-single-pic-base when supported
- ARM: backtrace-clang: only dump saved registers of valid frames
- vfs: add renameat2() with RENAME_NOREPLACE
- proc: add /proc/&lt;pid>/smaps_rollup
- locks: backport open file description locks (F_OFD_GETLK/SETLK/SETLKW)
- ARM: allow a 300 Hz tick on Exynos (HZ_300_EXYNOS)
- cgroup: let CAP_SYS_NICE move tasks in cpuset, blkio and cpu
- fuse: backport the writeback cache (3.15) with writepages (3.13), strictlimit (3.12) and later fixes
- thermal: exynos3475: make CPU throttling work
- exynos3475: add an optional overclock (UNSTABLE, off by default)
- ARM: configs: gteslte: 2 MB log buffer, enable ZRAM
- ARM: configs: enable UID_SYS_STATS and task I/O accounting
- ARM: configs: gteslte: enable CPU_FREQ_TIMES
- ARM: configs: gteslte: enable SECURITY_PERF_EVENTS_RESTRICT
- ARM: configs: gteslte: enable INET_UDP_DIAG
- ARM: configs: gteslte: enable cpusets, memory and blkio cgroups
- ARM: configs: gteslte: disable NFC
- ARM: configs: gteslte: disable AUDITSYSCALL
- ARM: configs: gteslte: disable LOCALVERSION_AUTO
- ARM: configs: gteslte: disable RT_GROUP_SCHED

### Common device tree

- Fix the build on Android 11
- sepolicy: update for Android 11 and enforcing mode
- camera wrapper: serialize opens, release the HAL, close leaked nodes
- camera wrapper: orientation from ro.vendor.camera.orientation.&lt;id>
- init: tune the CPU and GPU governors
- power: add a power HAL with CPU and GPU touch boost
- sepolicy: let Settings read the battery capacity
- init: use CFQ on the eMMC
- BoardConfig: build the kernel with clang 11
- fstab: add 1 GB of zram
- BoardConfig: set the 32-bit binder ABI
- sepolicy: allow the Bluetooth HAL to use its UART
- libcamera_client shim: add KEY_ISO and the old MemoryHeapBase constructor
- ueventd: let the camera use /dev/m2m1shot_jpeg
- graphics: run the composer as a service
- init: keep /dev/cpuctl at 0755
- gps: fix gpsd on Android 11
- props: drop the insecure adb defaults
- lineage.dependencies: list the repositories this tree uses
- BoardConfig: declare the kernel's memfd_create backport
- sensors: run the HAL as a service with the input group
- BoardConfig: use the stock libhwjpeg
- ueventd: ship the rules in vendor too
- init: do not create unused Samsung directories
- drm: use the matching T377W Widevine, OEMCrypto and HDCP blobs
- overlay: enable hardware PNO
- overlay: do not upgrade WPA2 networks to WPA3

### gteslte device tree

- init: drop the old libbase include path
- manifest: use hwbinder HALs and check the manifest
- props: set the camera orientation
- props: SCHED_FIFO for the top app's UI threads
- Use the Android Go defaults without ro.config.low_ram
- Use vendor/samsung/gteslte
- props: tune lmkd for 1.5 GB of RAM
- Tune memory for 1.5 GB
- Use the Lineage mini phone product
- overlay: fewer default Quick Settings tiles
- audio: lower the speaker gain by 3 dB
- swap: 1 GB swap file on /data
- audio: use the 6.0 HAL
- overlay: auto-brightness off by default
- init: create the camera-daemon cpuset
- overlay: no navigation bar
- sepolicy: label the battery, GPS and touchscreen sysfs nodes
- product: set the tablet characteristics
- overlay: turn off the wallpaper zoom

### Patches to other projects

- `frameworks_base`: SystemUI: draw round shapes without path tessellation
- `hardware_broadcom_wlan`: bcmdhd wifi_hal: nl80211 vendor group optional
- `hardware_interfaces`: gnss: 1.0 default HAL: lock the callback interfaces
- `hardware_interfaces`: hwc2on1adapter: report only real geometry changes to HWC1
- `hardware_samsung_slsi_exynos`: libfimg5x: -Wno-error for A12 clang
- `hardware_samsung_slsi_exynos`: libhwc: dynamic recomposition off by default (debug.hwc.dynamic_recomp), debug.hwc.debug mask property
- `hardware_samsung_slsi_exynos`: skip the source libhwjpeg when TARGET_USES_STOCK_LIBHWJPEG is set
- `hardware_samsung_slsi_exynos`: libhwc: reuse a static framebuffer target, optional third DMA overlay
- `hardware_samsung_slsi_exynos3475`: mobicore: do not build rootpa
- `packages_apps_Settings`: About: battery level and battery health (maximum capacity) entries
- `packages_modules_NetworkStack`: DataStallUtils: detect data stalls by DNS only
- `packages_providers_MediaProvider`: FuseDaemon: faster listings of large folders
- `packages_providers_MediaProvider`: FuseDaemon: less CPU per readdir entry and lookup
- `system_apex`: apexer: pass Android's mke2fs.conf to mke2fs (newer host e2fsprogs configs enable unknown features)
- `system_core`: init: turn off swap files before unmounting /data

## How the branches are organised

`fix/*`, `feature/*`, `config/*` and `security/*` hold one topic each, based on Lost-Entrepreneur439's
`lineage-17.1`, so that they can be taken separately. Topics that need others are stacked on them, and
`feature/android-12-*` in the device trees starts from the Android 11 branch. The `lineage-18.1` and `lineage-19.1` branches are all topics
together. The split was checked by comparing the sum of the parts with the original code.

## Final review

Before publishing, four independent reviews by separate Claude agents read the code. They found the root debug service, the
unsafe CPU speed in the governor settings, crashes in error paths of the touch, camera and USB code, leaked FUSE requests, CPU
groups that could end up empty, and configuration branches that did nothing on their own. All of it was fixed, and the
fixes were checked again. Every kernel branch compiles.

## Credits

[Lost-Entrepreneur439](https://github.com/Lost-Entrepreneur439) and [Exynos3475](https://github.com/Exynos3475) for
the trees this is based on, LineageOS and AOSP, and the authors of the backported commits, who are kept as their authors.
