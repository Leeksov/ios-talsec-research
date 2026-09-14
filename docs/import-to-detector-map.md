# Import → detector → event map

## Scope

All addresses are module-relative virtual addresses from an IDA database whose image base is `0x0`. They are not runtime addresses; use the process slide when correlating a loaded iOS image.

The sample is TalsecRuntime 6.14.1, arm64, SHA-256 `e5d412ae510275cd34b90e9c79d221c51a8ce046bdd49303a0e6d0aed9444ea9`.

## Event representation

The public Swift case, SDK `rawValue`, and internal tag differ. A runtime journal should keep both public representations.

| Tag | Public case | `rawValue` |
|---:|---|---|
| 0 | `signature` | `appIntegrity` |
| 1 | `jailbreak` | `privilegedAccess` |
| 2 | `debugger` | `debug` |
| 3 | `runtimeManipulation` | `hooks` |
| 4 | `passcode` | `passcode` |
| 5 | `passcodeChange` | `passcodeChange` |
| 6 | `simulator` | `simulator` |
| 7 | `missingSecureEnclave` | `missingSecureEnclave` |
| 8 | `systemVPN` | `systemVPN` |
| 9 | `deviceChange` | `deviceBinding` |
| 10 | `deviceID` | `deviceID` |
| 11 | `unofficialStore` | `unofficialStore` |
| 12 | `screenshot` | `screenshot` |
| 13 | `screenRecording` | `screenRecording` |
| 14 | `timeSpoofing` | `timeSpoofing` |

`SecurityThreat.rawValue.getter` is located at `0x5FFB8`. The common dispatcher is `0x3BF68`; it branches by tag to the event-specific reaction code and ultimately to `SecurityThreatCenter` at `0x3BA28`.

## Confirmed paths

| Imported API / low-level operation | Relevant wrapper(s) | Detector path | Delivered event | Confidence |
|---|---|---|---|---|
| raw `SVC #0x2A` with `X16=5` | `0x4000`–`0x4888` | `0x5587C` → `0x3EC0C` → `0x68D2C` → `0x24F7C` | tag 1, `jailbreak` | high |
| `_fork` | `0x4C84` | `0x3EC0C` privileged-access aggregate | tag 1, `jailbreak` | high |
| `_posix_spawn`, `_waitpid` | direct calls in `0x3EC0C` | same aggregate | tag 1, `jailbreak` | high |
| `_sysctl` | `0x5C60` → `0x5D08` | `0x69300` | tag 2, `debugger` | high |
| `_getppid` | direct call in `0x69300` | same debugger coordinator | tag 2, `debugger` | high |
| `_fcntl`, `_ioctl` | `0x5D4C` | `0x5D08` → `0x69300` | tag 2, `debugger` | high for code, medium for device-specific interpretation |
| `_sysctl` plus `UIDevice.model` | `0x573C` → `0x5A154` | startup coordinator `0x642BC` | tag 6, `simulator` | high |
| `_dyld_get_image_name` | `0x4BF4` → `0xB808` | loaded image-path marker scan | tag 3, `runtimeManipulation` | high |
| `_dyld_get_image_header` | `0x4CA0` → `0x3D51C` | provisioning/encryption provenance path | tag 11, `unofficialStore` | high |
| `CFNetworkCopySystemProxySettings` | `0x59800` → `0x59E8C` | VPN/proxy configuration path | tag 8, `systemVPN` | high |
| `LAContext.canEvaluatePolicy` | `0x1B9AC` | startup/resume coordinators | tag 4, `passcode` | high |
| `SecItemCopyMatching`, `SecKey*` | `0x23788` | device-binding state comparison | tag 9, `deviceChange` | high |
| Secure Enclave key attributes | `0x5F7A4` → `0x5DE8C` | secure storage check | tag 7, `missingSecureEnclave` | high |
| `NWConnection` over UDP | `0x6FC4` → `0x64D70` → `0x64F68` | NTP/time comparison | tag 14, `timeSpoofing` | high |
| UIKit screenshot notification | `0x653EC` → `0x69A30` | screenshot notification route | tag 12, `screenshot` | high |
| UIKit capture-state notification | `0x655A4` → `0x654C4` → `0x69A30` | screen-recording state route | tag 13, `screenRecording` | high |

## Detector notes

### Privileged access / jailbreak

The direct-call group contains thirteen XOR-decoded filesystem probes. They aggregate in `0x5587C`, whose result enters `0x3EC0C`. The same aggregate includes process-creation attempts, local process/environment observations, and additional low-level checks. A non-empty aggregate is entered under top-level key 1 by `0x68D2C`; `0x24F7C` emits tag 1 through `SecurityThreatCenter`.

This proves a multi-signal detector. It does not justify claiming that any individual signal alone will always cause the application to block: SDK detection and application response are separate layers.

### Debugger

`0x5C60` queries `KERN_PROC_PID` for the current process through `_sysctl` and inspects a process flag. `0x5D08` calls this path repeatedly, then applies a descriptor/TTY heuristic in `0x5D4C`; only after preceding checks are negative does `0x69300` compare the parent PID. A positive result maps to tag 2 and is dispatched on the main queue.

No `_ptrace` import is present. That does not weaken the observed debugger route, and it does not rule out all runtime-resolved or generated code outside the static path.

### Runtime manipulation / hooks

`0xB808` enumerates loaded dyld image names and compares each path with a static set of marker substrings. A non-empty result follows the tag 3 route both during initial startup (`0x642BC`) and the periodic cycle (`0x65664`). The fallback interval is 60 seconds if not overridden by configuration.

The dynamic lookup of `objc_addLoadImageFunc` in `0x21297C` is not this detector. Its callback manages Swift `__swift5_proto` metadata ranges and does not lead to `SecurityThreatCenter`.

### App integrity / signature

Tag 0 begins at `0x64B20`, which calls `0x3C504`. The code obtains `embedded.mobileprovision`, evaluates configured bundle IDs and Team ID, and extracts profile attributes needed for identity comparisons. `0x3BF68` case 0 eventually dispatches tag 0.

This sample does not use a direct `SecCode` or `csops` import for that route. Treat it as a provisioning/configuration identity check rather than assuming a single generic cryptographic signature API.

### Unofficial installation

`0x4CA0` parses the main image load commands for `LC_ENCRYPTION_INFO_64` and reads `cryptid`. `0x3D51C` combines this signal with embedded provisioning state and bundle-resource checks. Non-empty evidence is inserted under tag 11 and dispatched by `0x5D69C`.

It is a distribution/provenance heuristic; one static attribute does not prove a particular app store.

### Secure storage and device binding

Security.framework imports support separate concerns. The code uses Keychain and `SecKey` operations to persist/check device-bound state and to validate encrypted/decrypted random material. Secure Enclave attributes drive the tag 7 route. Their presence must not be mislabelled as jailbreak or signature detection.

### Time and screen events

The time route builds an NTP UDP endpoint on port 123 and feeds results into tag 14. Screen events arise from standard UIKit notifications; screen-capture blocking is a separate public API from event detection.

## Delivery semantics

`0x3BA28` builds a closure and schedules handler delivery on the main queue. Detection time, backend/telemetry work, and callback time can differ. A research run should retain timestamps and wait through the initial and periodic windows before calling a result negative.
