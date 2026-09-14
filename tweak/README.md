# TalsecVeil — reference bypass tweak

A Theos tweak (pure C++, no Logos) that neutralises the jailbreak / debugger / hook detection checkpoints of TalsecRuntime 6.14.1 as documented in [detector-verification-2026-09-14.md](../docs/detector-verification-2026-09-14.md). Two layers, matching the two ways the framework probes the system:

## Layer 1 — GOT rebinds (fishhook)

`rebind_symbols_image` scopes every rebinding to the TalsecRuntime image only; the host application keeps its own imports.

| Import | Replacement behaviour |
|---|---|
| `sysctl` | run the real call, then clear `P_TRACED (0x800)` at `kinfo_proc + 32` for `KERN_PROC_PID` of the current process |
| `fcntl` | `F_GETPATH` on fds 0–2 reports `/dev/null` (the benign branch of `0x5D4C`) |
| `ioctl` | request `0x4004667A` fails with `ENOTTY` |
| `getppid` | `1` (launchd) |
| `fork` / `posix_spawn` | fail with `EPERM` |
| `waitpid` | fail with `ECHILD` |
| `connect` | loopback to ports 27042/4444 → `ECONNREFUSED` (kills `0x4B08` and the tag-3 port checks) |
| `fopen`, `realpath$DARWIN_EXTSN`, `stat`, `lstat`, `access` | indicator paths → `ENOENT` |
| `_dyld_get_image_name` / `_dyld_get_image_header` | filtered enumeration: injection-related image names (and this tweak's own dylib, even renamed) never appear; the "walk until NULL" scanner stays consistent |

## Layer 2 — raw syscall trampolines

The filesystem probes bypass libc entirely (`x16=5`, `svc #0x2a`), so GOT hooks cannot see them. `src/svc_trampoline.cpp` therefore:

1. scans the framework's `__TEXT` for any `svc` instruction (`(word & 0xFFE0001F) == 0xD4000001` — any immediate, `#0x2a` included);
2. `mmap`s an anonymous RWX region within ±128 MiB of the image (near-branch radius; tries `MAP_JIT` then plain, toggling `pthread_jit_write_protect_np` when present);
3. emits one machine-code stub per site:
   - saves `x0`–`x30` and NZCV into a 288-byte frame (x16 — the Darwin syscall number register — is never clobbered on the fake paths and reloaded before the real `svc`);
   - calls a C++ dispatcher (`site id`, saved frame, out-slot) that decides per syscall number: `open` on an indicator path → ENOENT, `fork` → EPERM, `waitpid` → ECHILD, `getppid` → 1, `posix_spawn` → EPERM, `sysctl KERN_PROC_PID` → real call with P_TRACED scrubbed, everything else → passthrough;
   - fake results reproduce the Darwin convention exactly: value in `x0`, error signalled through **NZCV.C** (`adds xzr,xzr,xzr` for success, `cmp w0,w0` for error), then branches back to the original site + 4;
   - real syscalls re-execute inline (`svc #0x80`) with every register restored from the frame;
4. rewrites each `svc` to a near `B` into its stub after `vm_protect(... VM_PROT_COPY)`, invalidates the icache, and restores page protections.

## Build

```sh
THEOS=~/theos make          # produces .theos/.../TalsecVeil.dylib (and a rootless .deb via `make package`)
```

Requires a Theos checkout with an iOS SDK. `MODULESFLAGS :=` is cleared in the Makefile because the libc++ in older SDKs does not build as a clang module under current Xcode toolchains.

Filter: `talsecveil.plist` limits loading to bundle `ru.dixy.release` — edit for your own target.

## Verification

The generator + dispatcher were validated by execution on macOS arm64 (same user→kernel convention: x16 number, x0 result/errno, carry flag signalling). [tests/host_trampoline_test.cpp](tests/host_trampoline_test.cpp) copies a probe function into an RWX page, patches it with `tramp::install`, and asserts: real opens succeed, indicator opens return ENOENT with C=1, fork returns EPERM, getppid returns 1, and the sysctl path clears P_TRACED. All checks pass:

```sh
clang++ -std=gnu++20 -O1 -I src tests/host_trampoline_test.cpp \
    src/svc_trampoline.cpp src/pathfilter.cpp -o host_test && ./host_test
```

## Known limits

- The stub returns through `x17` (it is an intra-call scratch register on Darwin); a callee that keeps a meaningful value in `x17` across an inline `svc` would break. Nothing in this sample does.
- No defence against `__TEXT` self-checksumming is implemented — none exists in this sample (no such route found; see verification doc). If a future build adds one, the 13 patched dwords would need to be served clean through an `fread`/`mmap` hook.
- Detection of the tweak's own dylib relies on name matching; the dylib path is registered at construction, but a Talsec build comparing image *code signatures* would require more.
- Tags unrelated to concealment (signature, deviceBinding, Secure Enclave, timeSpoofing, capture) are intentionally untouched.
