# String inventory

## Why there is no `all-strings.txt`

The repository deliberately does not publish a complete raw or decoded string dump. In this sample, some decoded values are direct detector indicators. Publishing them as a ready-to-search list would turn a research archive into a concrete detector-evasion catalogue.

This folder records the scope, counts, and construction methods so another researcher can evaluate coverage without receiving a preprocessed indicator corpus.

## Inventory measurements

| Measurement | Result | Method |
|---|---:|---|
| IDA-recognized strings | 46,992 | settled IDA database, all supported string encodings |
| Printable contiguous sequences | 14,390 | `strings -a -n 4` on the arm64 framework binary |
| Printable absolute-path-like sequences | 29 | same raw scan; not all are detector inputs |
| TalsecRuntime text mentions | 56 | same raw scan |
| OpenSSL text mentions | 68 | same raw scan |
| XOR decoder call sites | 17 | xref analysis of `0x5704` |
| Direct low-level path-probe wrappers | 13 | code range `0x4000`–`0x4888` |

The two total-string counts intentionally differ. IDA recognizes strings from more than one representation; `strings(1)` only reports printable contiguous byte runs.

## String classes found in the sample

| Class | Construction | Example evidence | Research relevance |
|---|---|---|---|
| Public event vocabulary | regular Swift metadata / literals | `SecurityThreat.rawValue` at `0x5FFB8` | callback interpretation |
| Framework and protocol names | Swift reflection / mangled names | `SecurityThreatCenter`, detector type names | architecture mapping |
| Third-party library text | regular contiguous strings | OpenSSL and networking internals | dependency attribution |
| Fragmented Swift markers | scalar conversion + `String.append` | `0x5EB1C` callers | loaded-image detector analysis |
| XOR-decoded C strings | bytewise decoder `0x5704` | 17 xrefs; output buffers passed to probes | protected detector inputs |

## Public event vocabulary

These values are intentionally retained because they are the documented public callback surface rather than hidden detector input.

```text
appIntegrity
privilegedAccess
debug
hooks
passcode
passcodeChange
simulator
missingSecureEnclave
systemVPN
deviceBinding
deviceID
unofficialStore
screenshot
screenRecording
timeSpoofing
```

See [the event map](../docs/import-to-detector-map.md#event-representation) for the matching Swift cases and internal tags.

## Reproducibility boundary

If a reviewer possesses the same authorised sample, they can regenerate a local raw dump and compare its count, SHA-256, and offsets with this inventory. See [xor-callsite-manifest.md](xor-callsite-manifest.md) for the address-level evidence. Do not commit the resulting raw dump, decrypted strings, signing assets, or device-specific logs to this repository.
