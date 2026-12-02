# VPNHide Next

This repository provides two ways to integrate VPNHide with an Android kernel:

- `kmod` — an external KernelSU module (`vpnhide_kmod.ko`);
- `kpatch` — static integration of the driver directly into the kernel sources.

## Building kmod

`kmod/build.py` builds a ZIP module for the selected KMI. By default it uses the DDK container `ghcr.io/ylarod/ddk-min`. A local build therefore requires Docker or Podman and the Android NDK for building `vpnhide-ctl` and `vpnhide-daemon`.

```bash
# Build one variant (android14-6.1 by default)
./kmod/build.py --kmi android14-6.1

# Build all supported variants
./kmod/build.py --all
```

The resulting archive is written to the repository root:

```text
vpnhide-kmod-<kmi>.zip
```

The userspace daemon is kept in `daemon/`: `main.c` owns the event loop,
while network state, file hiding, statistics, owned ports, and config reloads
live in focused modules. The module build still packages it as
`vpnhide-daemon`.

Supported variants are: `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, and `android17-6.18`.

The in-tree kpatch compatibility profiles additionally cover android lineage 4.9.337, 4.14.336, 4.19.325, and Android common 5.4 (`android-4.9`, `android-4.14`, `android-4.19`, `android12-5.4`). Local QEMU matrices always run one build/container at a time. Test containers default to 32 compiler jobs with an 11 GiB hard memory limit; override these with `VPNHIDE_BUILD_JOBS` and `VPNHIDE_BUILD_MEMORY` for smaller hosts.

If the kernel sources and LLVM are already available locally, the container can be skipped:

```bash
./kmod/build.py \
  --kmi android14-6.1 \
  --kdir /path/to/kernel \
  --clang-dir /path/to/clang/bin
```

The KMI must match both the kernel sources and the target device. To install a built module on a connected rooted device:

```bash
./scripts/deploy-kmod.sh android14-6.1
```

The script checks the device KMI, builds the module, pushes it over ADB, and reboots the device.

### SUSFS path hiding

The daemon registers each active VPN interface path once through SUSFS
`add_sus_path_loop` (`ksud susfs add-sus-path-loop` on SukiSU Nova) so GKI
SUSFS re-applies the rule for newly spawned non-root processes. When an
already-registered path is recreated or receives a new dynamic inode (for
example under `/proc/sys/net/`), the daemon updates its cache entry in place
and invokes `add_sus_path` (`add-sus-path`) instead of appending duplicate loop
rules. Older `ksud` builds that only advertise `add-sus-path-loop` keep the
initial loop registration without repeating loop appends. If SUSFS or its
command binary is unavailable or fails, the daemon backs off, writes a
rate-limited message to `daemon.log`, and leaves the remaining kmod hooks
unaffected.

### NoMount path hiding

When `globalConfig.useNoMountForFileHiding` is `true`, the daemon uses the
installed NoMount module instead of SUSFS. It invokes
`/data/adb/modules/nomount/bin/nm rule add --whiteout <path>` for each active
VPN interface path during every interface-list update. Repeating `add` updates
NoMount's virtual-path binding, including after an interface is recreated;
rules for interfaces that have disappeared are intentionally left in place.
NoMount must be installed and active; otherwise the daemon continues without
filesystem path hiding and logs the unavailable binary.

## Applying kpatch

`kpatch` does not produce a `.ko` file. It copies the driver into `security/vpnhide`, copies the public header into `include/linux`, and structurally injects the call sites for every supported profile, including legacy 4.9, 4.14, 4.19, and 5.4. VPNHide must then be built into the kernel with `CONFIG_VPNHIDE=y`.

The source tree must be clean before applying the integration:

```bash
./kpatch/scripts/apply.sh \
  /path/to/kernel/common \
  android14-6.1
```

Enable the following kernel configuration and build the kernel using the normal GKI/Kleaf workflow for that tree:

```text
CONFIG_VPNHIDE=y
```

The second argument to `apply.sh` selects the compatibility profile. The supported versions are the same as those listed above.

`upstream-4.9` is pinned to Linux `v4.9.337` and is intended for Android
kernel trees whose relevant networking code remains close to upstream 4.9.
Like the other legacy profiles, it is not a universal OEM profile: the structural injector deliberately
stops when a source shape differs instead of applying a fuzzy patch.

For a quick QEMU build and runtime check:

```bash
./kpatch/test/build-kernel.sh android14-6.1
./kpatch/test/run.sh android14-6.1
```

The legacy 4.9 QEMU gate is reproducible with:

```bash
./kpatch/test/build-kernel.sh upstream-4.9
./kpatch/test/run.sh upstream-4.9
```

Linux kernels before 4.16 lack the named-BPF-map ABI needed by the BPF laundering vector
and the UDP GSO (`UDP_SEGMENT`) API. The harness reports those two vectors as
`SKIP` for this profile; every vector supported by the kernel remains a
required pass.

To run the complete matrix sequentially, including clean builds for the
legacy 4.9, 4.14, 4.19, and 5.4 profiles:

```bash
./kpatch/test/run-local-container.sh
```

The test build uses the DDK container and stores the result at `kpatch/test/.cache/<kmi>/Image`. It is intended for validation and does not replace the vendor/GKI build workflow used for a production Android kernel.
