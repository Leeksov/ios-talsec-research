# String inventory

## Scope update (2026-09-14)

The earlier redaction decision ("no decoded corpus in this repository") has been superseded by the repository owner: the complete decoded XOR corpus, the key, the algorithm, and the scalar-constructed markers are now published in [decoded-xor-corpus.md](decoded-xor-corpus.md) as the companion to the reference bypass tweak in [tweak/](../tweak/README.md). The inventory below remains accurate; the older redacted evidence files ([xor-callsite-manifest.md](xor-callsite-manifest.md), [plaintext-evidence.md](plaintext-evidence.md)) are retained for provenance.

## Why the raw dump is still not committed

A complete raw/decoded string dump of every segment is still not committed: only indicator-relevant values (the XOR decoder's callsite corpus and the scalar markers) are published, each with its address, so reviewers can regenerate and diff the rest locally.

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

If a reviewer possesses the same authorised sample, they can regenerate a local raw dump and compare its count, SHA-256, and offsets with this inventory. See [xor-callsite-manifest.md](xor-callsite-manifest.md) for the address-level evidence and [decoded-xor-corpus.md](decoded-xor-corpus.md) for the published decode. Do not commit raw dumps, signing assets, or device-specific logs to this repository.
