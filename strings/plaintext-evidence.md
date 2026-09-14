# Plaintext evidence

This page distinguishes decoded values that are useful to verify the decoder from hidden detector-input values that are intentionally not published.

## Confirmed, non-sensitive plaintext samples

| Decoder caller | Plaintext | Downstream use |
|---:|---|---|
| `0x4B08` | `127.0.0.1` | loopback TCP helper used by a privileged-access aggregate |
| `0x5D4C` | `/dev/null` | descriptor/terminal heuristic in the debugger route |
| `0x5D4C` | `/dev/tty` | descriptor/terminal heuristic in the debugger route |
| `0x5A98` | provisioning-profile resource path | identity/profile lookup used by the app-integrity route |

The first three values independently validate the bytewise XOR interpretation: their ciphertext input is passed to `0x5704`, which writes a NUL-terminated output buffer later consumed by the listed APIs.

## Redacted detector inputs

Thirteen other decoder callers at `0x4000`–`0x4888` pass decoded filesystem values into raw low-level probes and then into the `jailbreak` / `privilegedAccess` aggregate. Their exact plaintext values are not retained in this repository because they would provide a direct detector-evasion catalogue.

The following facts are still reproducible from the authorised sample:

| Property | Evidence |
|---|---|
| Number of redacted values | 13 |
| Caller range | `0x4000`–`0x4888` |
| Decoder | `0x5704` |
| Probe form | `X0 = decoded path`, `X1 = 0`, `X16 = 5`, `SVC #0x2A` |
| Aggregator | `0x5587C` → `0x3EC0C` |
| Public outcome | tag 1 → `jailbreak` / `privilegedAccess` |

See [xor-callsite-manifest.md](xor-callsite-manifest.md) for the complete address-level map and [import-to-detector-map.md](../docs/import-to-detector-map.md) for event delivery.
