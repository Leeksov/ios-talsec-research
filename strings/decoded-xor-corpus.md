# Decoded XOR indicator corpus

Complete decoded corpus for the repeating-key XOR decoder at `0x5704` in the analysed TalsecRuntime 6.14.1 sample (SHA-256 `e5d412ae510275cd34b90e9c79d221c51a8ce046bdd49303a0e6d0aed9444ea9`). This supersedes the earlier redaction decision in this folder — the corpus is now published deliberately as the companion to [the reference bypass tweak](../tweak/).

## Algorithm

```c
// 0x5704 — decoded from the sample
void xor_decode(const char *encoded, char *out, size_t len) {
    const uint8_t *key = (const uint8_t *)0x21D714; // module-relative
    for (size_t i = 0; i < len; ++i)
        out[i] = encoded[i] ^ key[i];   // no wraparound: the block at
                                        // 0x21D714 is the key pre-repeated
    out[len - 1] = 0;                   // last output byte is force-NULed
}
```

Two properties worth noting for anyone re-deriving the corpus:

- The decoder walks the key block linearly. The block at `0x21D714` is the 16-byte key repeated, so the effective cipher is a classic repeating-key XOR with period 16.
- Because `out[len - 1]` is force-NULed, the final byte of each plaintext is not encoded anywhere — encoded blobs are one byte shorter than the `len` passed at the callsite.

## Key

Offset `0x21D714`, 16 bytes, repeated for the whole block:

```text
dc 6a 30 a0 3e 3e fa 01 94 7d 0c d3 fc 30 30 90
```

## Filesystem probe paths (13 raw `svc #0x2a` wrappers)

Each wrapper decodes one path and executes `open(path, O_RDONLY)` inline with `x16 = 5` and `svc #0x2a` (non-standard immediate — the kernel ignores it, but it evades naive `svc #0x80` scanners). One blob lives in an instruction immediate, not in a data segment, which is why segment scans miss it.

| # | Wrapper | XOR callsite | `svc` site | Encoded blob | Decoded path |
|--:|---|---|---|---|---|
| 1 | `0x4000` | `0x4048` | `0x4064` | `0x243BA0` | `/var/lib/dpkg/status` |
| 2 | `0x40B4` | `0x40FC` | `0x4118` | `0x243BB5` | `/Applications/Cydia.app` |
| 3 | `0x4168` | `0x41B8` | `0x41D4` | `0x243BCD` | `/Library/MobileSubstrate/DynamicLibraries/0Shadow.plist` |
| 4 | `0x4224` | `0x426C` | `0x4288` | `0x243C05` | `/var/mobile/Serotonin.jp2` |
| 5 | `0x42D8` | `0x4324` | `0x4340` | `0x243C1F` | `/basebin/.fakelib/systemhook.dylib` |
| 6 | `0x4390` | `0x43D0` | `0x43EC` | `0x243C42` | `/var/jb/basebin` |
| 7 | `0x443C` | `0x4488` | `0x44A4` | `0x243C52` | `/var/jb/etc` |
| 8 | `0x44F4` | `0x4540` | `0x455C` | `0x243C5E` | `/var/jb/usr` |
| 9 | `0x45A8` | `0x45F4` | `0x4610` | `0x243C6A` | `/var/jb/.procursus_strapped` |
| 10 | `0x465C` | `0x46A8` | `0x46C4` | `0x243C86` | `/var/jb/.installed_dopamine` |
| 11 | `0x471C` | `0x4764` | `0x4780` | `0x243CA2` | `/private/var/jb/basebin/.fakelib/systemhook.dylib` |
| 12 | `0x47D0` | `0x481C` | `0x4838` | `0x243CD4` | `/private/var/jb/.installed_dopamine` |
| 13 | `0x4888` | `0x48CC` | `0x48E8` | immediate `0x985411D2511CF3` | `/var/jb` |

The set is clearly tuned for rootless jailbreaks (Dopamine / Procursus: `/var/jb`, `.procursus_strapped`, `.installed_dopamine`, `basebin/.fakelib/systemhook.dylib`) with legacy coverage (dpkg, Cydia, MobileSubstrate) and one tool-specific marker (`Serotonin.jp2`, `0Shadow.plist`).

## Remaining XOR call sites

| Wrapper / helper | XOR callsite | Decoded value | Role |
|---|---|---|---|
| `0x4B08` (loopback) | `0x4B80` | `127.0.0.1` | `connect()` probe against tool listener ports |
| `0x5B10` (profile path) | `0x5B10` | `/embedded.mobileprovision` | tag 0 provisioning validation |
| `0x5D4C` (descriptor heuristic) | `0x5DA4` | `/dev/null` | benign fd-2 path reference |
| `0x5D4C` (descriptor heuristic) | `0x5DC8` | `/dev/tty` | `fcntl(2, F_GETPATH)` result matching this prefix → tag 2 |

The `/dev/null` and `/dev/tty` blobs are assembled on the stack from instruction immediates (`qmemcpy`/`strcpy` of encoded qwords), not from data-segment literals.

## Scalar-constructed strings (not XOR)

Built one Unicode scalar at a time through `0x5EB1C` + `String.append`, so they never exist as contiguous literals:

| Builder | Scalars | Value | Consumer |
|---|---|---|---|
| `0xB418` | `46 72 69 64 61` | `Frida` | loaded-image name marker (tag 3) |
| `0xB418` | `46 6c 79 4a 42` | `FlyJB` | loaded-image name marker (tag 3) |
| `0x2DE24` | `4e 65 65 64 6c 65` | `Needle` | appended as evidence when port 4444 answers |

Loopback ports passed to `0x4B08`: `0x69A2` = **27042** (frida-server default), `0x115C` = **4444** (Needle / gadget listeners).

## Reproduction

Decode any candidate blob as `plain[i] = enc[i] ^ key[i % 16]` and require printable ASCII up to the first NUL. Note that random data segments produce short coincidental matches (7-byte garbage in `__const`); real blobs are the ones referenced from the 17 callsites of `0x5704` listed above.
