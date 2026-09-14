# XOR callsite manifest

## Decoder

| Field | Value |
|---|---|
| Decoder RVA | `0x5704` |
| Operation | repeated-key bytewise XOR followed by NUL termination |
| Key storage RVA | `0x21D714` |
| Static code xrefs | 17 |
| Analysis result | confirmed by decompiled loop and caller data flow |

## Callsite groups

| Group | Caller RVAs | Decoder invocation count | Downstream behavior |
|---|---|---:|---|
| Filesystem evidence probes | `0x4000`–`0x4888` | 13 | direct raw `SVC` wrappers → privileged-access aggregate → tag 1 |
| Local endpoint helper | `0x4B08` | 1 | loopback TCP probe used by the privileged-access aggregate |
| Provisioning resource path | `0x5A98` | 1 | profile lookup used by identity/provisioning checks |
| Descriptor/TTY heuristic | `0x5D4C` | 2 | debugger helper → tag 2 |

## Why plaintext is redacted

The 13 filesystem values are direct RASP detector inputs. A plaintext address-to-indicator table would be operational guidance for hiding jailbreak traces from this concrete sample. This manifest preserves the reproducible proof path:

```mermaid
flowchart LR
    Encoded["Encoded bytes"] --> XOR["XOR decoder 0x5704"]
    XOR --> Buffer["Plaintext buffer"]
    Buffer --> Probe["Direct SVC / API probe"]
    Probe --> Aggregate["Detector aggregate"]
    Aggregate --> Event["SecurityThreat tag"]
```

The non-sensitive public `rawValue` vocabulary remains in [README.md](README.md#public-event-vocabulary), and the import-to-event delivery chains remain in [../docs/import-to-detector-map.md](../docs/import-to-detector-map.md).
