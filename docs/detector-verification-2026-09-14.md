# Detector verification pass — 2026-09-14

Second verification pass over the same sample (TalsecRuntime 6.14.1, SHA-256 `e5d412ae510275cd34b90e9c79d221c51a8ce046bdd49303a0e6d0aed9444ea9`), performed while building the [reference bypass tweak](../tweak/). Every claim below was re-derived from the decompiler/disassembler output of the settled database; addresses are module-relative (image base `0x0`).

This pass confirms the existing [detector checkpoints](detector-checkpoints.md) and adds implementation detail that the earlier redacted write-ups intentionally omitted. Anything not listed here as **confirmed absent** was not searched exhaustively.

## Jailbreak / privilegedAccess (tag 1) — confirmed

- Thirteen wrappers `0x4000`–`0x4888`: decode one path each (see [the corpus](../strings/decoded-xor-corpus.md)), then `open(path, O_RDONLY)` inline: `x16 = 5`, `svc #0x2a`. Success/failure is returned as fd plus the packed NZCV bits, so the aggregate reads both.
- Aggregate `0x5587C` combines all thirteen probe results, then feeds `0x3EC0C`.
- `0x3EC0C` logic: `fork() >= 0` (via `0x4C84`); **if fork fails**, it falls back to `posix_spawn(...)` + `waitpid` — process creation is the signal, either route suffices.
- Loopback helper `0x4B08(AF_INET, SOCK_STREAM)`: decodes `127.0.0.1`, `inet_pton`, `connect` to a caller-supplied port; success = evidence. Called with `0x69A2` (27042, frida-server) and `0x115C` (4444).
- Aggregate `0x5587C` also folds in `0x3EF74` (large Swift collector) and `0x4F8B8` — process/environment observations not fully decomposed in this pass.

## Debugger / debug (tag 2) — confirmed

- `0x5C60`: `sysctl` MIB `{CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()}`, `oldlen = 648`; reads the flag **at kinfo_proc offset 32** (`kp_proc.p_flag`) and tests `& 0x800` (P_TRACED). Offset 32, not the 0x280 that several public bypass snippets use.
- `0x5D08`: calls `0x5C60` three times and ORs the results.
- `0x5D4C` descriptor heuristic, fully recovered:
  - `fcntl(2, F_GETFL)` must succeed;
  - `fcntl(2, F_GETPATH)` result is compared against the decoded strings `/dev/null` (benign → 0) and `/dev/tty` (8-char prefix match → detected → 1);
  - otherwise `ioctl(2, 0x4004667A, &out)` must fail, or `out == 2` (tty/pty session evidence).
- Coordinator `0x69300`: `0x5D08() > 0 || 0x5D4C() >= 1 || getppid() != 1` → tag 2.

## RuntimeManipulation / hooks (tag 3) — confirmed

- Marker set built by `0xB418`: `Frida`, `FlyJB` (scalar-by-scalar, no contiguous literal).
- `0xB808`: if loopback port 27042 answers, appends `Frida`; if 4444 answers, appends `Needle` (built by `0x2DE24`); then walks `_dyld_get_image_name(i)` **until the returned name is NULL** (no `_dyld_image_count` import) and substring-matches every loaded image path against the marker set.
- Callers: startup `0x643CC`/`0x642BC` and periodic `0x656A8`/`0x65664` (60 s fallback cadence).

## Simulator (tag 6) — confirmed

- `0x573C(name)`: `sysctl` MIB `{CTL_KERN, KERN_PROC, KERN_PROC_ALL}`; iterates 648-byte `kinfo_proc` entries comparing `p_comm` (entry offset 243) against `name` and reading a flag (entry offset 32) `& 4`.

## Signature / unofficialStore / deviceBinding / Secure Enclave / VPN / passcode / time / capture

Re-confirmed at the checkpoint level documented in [detector-checkpoints.md](detector-checkpoints.md); no new detail added in this pass.

## Confirmed absent (searched, this pass)

- **No `_ptrace` import**, and no `PT_DENY_ATTACH` route in the debugger path.
- **No `csops`/`SecCode` import** — tag 0 is provisioning-profile identity only.
- **No `stat`/`lstat`/`access`/`open` imports** — filesystem probing is raw `svc` only; the libc imports in this class are `fopen`/`realpath` (profile parsing) and `fcntl`/`ioctl`/`sysctl` (debugger).
- **No URL-scheme (`canOpenURL`) probe** in the confirmed paths.
- No evidence of a `__TEXT` self-checksum in the jailbreak/debugger/hook routes (the `fread`/`fwrite` imports belong to profile/telemetry paths).

## Bypass surface used by the reference tweak

| Checkpoint | Layer | Mechanism |
|---|---|---|
| 13 raw `open` probes + raw fork/spawn/getppid | svc trampoline | per-`svc` stub in RWX near the image; dispatcher fakes ENOENT / EPERM / ECHILD / ppid=1 with the Darwin carry-flag convention |
| `sysctl` P_TRACED (import + raw svc) | both | post-call scrub of kinfo_proc offset 32 `&= ~0x800` |
| `fcntl` F_GETPATH / `ioctl` 0x4004667A | fishhook | report `/dev/null` for fds 0–2; fail the ioctl |
| loopback 27042/4444 | fishhook | `connect` to loopback:probed-port → ECONNREFUSED |
| image scan `Frida`/`FlyJB` | fishhook | filtered `_dyld_get_image_name`/`_dyld_get_image_header` enumeration, tweak's own dylib included |
| `fopen`/`realpath`/`stat`-class | fishhook | indicator paths → ENOENT |

See [tweak/README.md](../tweak/README.md) for the implementation and its limits.
