# String handling and XOR obfuscation

## Finding

XOR obfuscation is confirmed in this sample. It is not the only string-construction technique.

| Mechanism | Function | Role |
|---|---:|---|
| Repeating-key bytewise XOR | `0x5704` | Decodes selected C strings before low-level probes and profile access |
| Unicode-scalar to UTF-8 construction | `0x5EB1C` | Builds Swift strings one character at a time |
| `String.append` chains | multiple callers | Assembles marker strings without storing a contiguous plaintext literal |

## XOR decoder

`0x5704` walks an input buffer, XORs each byte with a byte from a static repeated key block at `0x21D714`, and writes a NUL-terminated output buffer. There are seventeen static call sites:

- thirteen low-level filesystem probe wrappers;
- one loopback network helper;
- two debugger/descriptor helper branches;
- one profile-path construction route.

This supports the conclusion that some detector strings are deliberately hidden from ordinary contiguous-string scans.

The repository intentionally does not publish the key, the complete decoded corpus, or a process for neutralising those probes. Those details are unnecessary to reproduce the evidence path or validate the public callback behavior.

## Swift strings are different

The hook/image scanner uses `0x5EB1C` plus `String.append`, rather than XOR. The helper converts a Unicode scalar into UTF-8; its callers assemble marker text one scalar at a time. A short-string scan can therefore miss data without any encryption being involved.

## Practical analysis rule

Do not infer one universal string-obfuscation scheme from a single unreadable literal. Follow the consumer:

```mermaid
flowchart LR
    A[Encoded or fragmented literal] --> B{Construction helper}
    B -->|0x5704| C[XOR-decoded C string]
    B -->|0x5EB1C + append| D[Swift String]
    C --> E[Low-level probe]
    D --> F[Image marker comparison]
```

This distinction is what lets the import-to-detector map separate direct raw probes from image-name matching.
