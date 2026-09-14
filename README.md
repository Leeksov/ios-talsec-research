<div align="center">

# TalsecRuntime 6.14.1 Research

Static import-to-detector mapping and runtime-observability tooling for one iOS arm64 TalsecRuntime sample.

![Static analysis](https://img.shields.io/badge/analysis-static-2F855A?style=flat-square)
![Runtime method](https://img.shields.io/badge/runtime-observation--only-2B6CB0?style=flat-square)
![Platform](https://img.shields.io/badge/platform-iOS%20arm64-4A5568?style=flat-square)
![Sample](https://img.shields.io/badge/sample-v6.14.1-805AD5?style=flat-square)

</div>

> [!IMPORTANT]
> This is a research record, not a bypass guide. It documents what the sample observes and how to verify callbacks without modifying the target or falsifying detector results.

## What is established

The analysed framework is an iOS arm64 `TalsecRuntime` 6.14.1 binary with SHA-256:

```text
e5d412ae510275cd34b90e9c79d221c51a8ce046bdd49303a0e6d0aed9444ea9
```

## Source application

| Field | Value |
|---|---|
| Bundle ID | 📦 `ru.dixy.release` |
| Application version | 🛠️ `4.13.1+1201` |
| App Store | 🔗 [apps.apple.com/app/id1411447398](https://apps.apple.com/app/id1411447398) |
| Framework path | `Runner.app/Frameworks/TalsecRuntime.framework/TalsecRuntime` |

The bundle identifier and version were verified from the extracted application's `Info.plist`. The repository does not distribute the application or framework binary.

The analysis follows calls from imported APIs and direct system calls to a `SecurityThreat` event and then to the registered public handler.

| Threat event | Confirmed evidence path |
|---|---|
| `jailbreak` / `privilegedAccess` | direct file probes, process-creation checks, local probes, Mach-based evidence → aggregate → tag 1 |
| `debugger` / `debug` | `sysctl(KERN_PROC_PID)`, parent PID, descriptor/TTY heuristic → tag 2 |
| `runtimeManipulation` / `hooks` | loaded-image name scan → tag 3 |
| `signature` / `appIntegrity` | provisioning profile, configured bundle ID and Team ID checks → tag 0 |
| `unofficialStore` | provisioning state, Mach-O encryption metadata, bundle provenance checks → tag 11 |
| `simulator` | process/model evidence → tag 6 |
| `passcode`, `missingSecureEnclave`, `systemVPN`, `deviceChange`, capture and time events | public iOS APIs mapped to tags 4, 7–14 |

```mermaid
flowchart LR
    A[Imported API or raw SVC] --> B[Small wrapper]
    B --> C[Detector / aggregate]
    C --> D[Threat tag]
    D --> E[SecurityThreatCenter]
    E --> F[Main-queue callback]
    F --> G[Application handler]
```

## Repository map

| Path | Purpose |
|---|---|
| [docs/import-to-detector-map.md](docs/import-to-detector-map.md) | Primary evidence record: import → wrapper → detector → event |
| [docs/detector-checkpoints.md](docs/detector-checkpoints.md) | Exact safe predicates, primary RVAs, and dispatch checkpoints |
| [docs/xor-and-string-obfuscation.md](docs/xor-and-string-obfuscation.md) | Confirmed XOR decoder and separate Swift string construction mechanism |
| [docs/runtime-verification.md](docs/runtime-verification.md) | Controlled callback-test protocol and interpretation rules |
| [docs/source-and-version-notes.md](docs/source-and-version-notes.md) | Official-source comparison and byte-identity caveats |
| [strings/README.md](strings/README.md) | String-inventory scope, counts, encodings, and publication boundary |
| [strings/xor-callsite-manifest.md](strings/xor-callsite-manifest.md) | Address-level XOR evidence manifest with safe redaction |
| [strings/plaintext-evidence.md](strings/plaintext-evidence.md) | Verified non-sensitive decoded values and redacted detector-input proof |
| [probe](probe) | Self-contained observation-only XcodeGen project |
| [scripts/validate_observation.py](scripts/validate_observation.py) | JSONL journal validator |
| [diagrams](diagrams) | Editable Mermaid source diagrams |

## Research method

1. Identify imports and raw `SVC` instructions.
2. Resolve each import slot through its stub and all direct callers.
3. Follow the caller to a detector or aggregate.
4. Confirm the resulting internal `SecurityThreat` tag.
5. Confirm that the tag reaches `SecurityThreatCenter` and the public callback path.
6. Verify runtime behavior only with a stock public handler that records events.

The full path matters. For example, `sysctl` belongs to distinct debugger and simulator routes; the import table alone cannot tell them apart.

## Runtime probe

The probe intentionally performs no interception. It creates an append-only JSONL event journal containing:

- run ID, sequence number, wall time, and uptime;
- Swift event case and `rawValue`;
- `onAllChecksFinished` delivery;
- framework version and hash metadata.

It has been compiled for `iphoneos` with code signing disabled. To install it, the owner must supply their own development signing team and an official public TalsecRuntime 6.14.1 XCFramework. See [probe/README.md](probe/README.md).

## Boundaries

- No target binary, private credentials, device logs, or signed application are committed.
- No patching, fishhook, trampoline, dynamic instrumentation, or return-value substitution is included.
- Some low-level indicator strings are intentionally summarized rather than enumerated, so the repository remains a research aid rather than a detector-evasion recipe.
- A positive callback establishes that the public event was delivered for that run. It does not prove that every internal sub-check ran, and an absent callback does not prove a detector is absent.

## Upstream references

- [Talsec freeRASP iOS API](https://docs.talsec.app/freerasp/freerasp/integration/ios/api.md)
- [Talsec threat-detection overview](https://docs.talsec.app/freerasp/freerasp/wiki/threat-detection.md)
- [Callback timing and completion semantics](https://docs.talsec.app/freerasp/freerasp/wiki/callback-delay-telemetry-impact-and-threat-scanning-completion-status.md)
- [Free-RASP-iOS release v6.14.1](https://github.com/talsec/Free-RASP-iOS/releases/tag/v6.14.1)
