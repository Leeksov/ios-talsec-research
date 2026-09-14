# Detector checkpoints

This table records exactly what can be established from the sample without publishing the hidden detector-input corpus. Addresses are module-relative VA for the analysed TalsecRuntime image base `0x0`.

| Event | What is checked | Primary implementation RVAs | Event checkpoint |
|---|---|---|---|
| `signature` / `appIntegrity` | Presence and parsing of `embedded.mobileprovision`; configured bundle-ID membership; configured Team ID and application-identifier suffix | coordinator `0x64B20`; validator `0x3C504`; Team-ID helper `0x5A1C`; application-ID helper `0x5BF0` | dictionary tag 0 at `0x64C18`; dispatcher case 0 at `0x3BF68` |
| `jailbreak` / `privilegedAccess` | Aggregate of raw filesystem evidence, process-creation capability, local endpoint observations, loader/environment evidence, and a Mach service probe | raw wrappers `0x4000`–`0x4888`; aggregate `0x5587C` and `0x3EC0C`; top-level coordinator `0x68D2C` | tag 1 at `0x68DB4`; reaction `0x24F7C` |
| `debugger` / `debug` | Current-process `KERN_PROC_PID` flag, parent PID, descriptor target and descriptor type | `0x5C60`, `0x5D08`, `0x5D4C`, coordinator `0x69300` | tag 2 at `0x693B0`; reaction `0x5E4F8` |
| `runtimeManipulation` / `hooks` | Marker matches against names of images currently loaded by dyld | image wrapper `0x4BF4`; scanner `0xB808`; periodic coordinator `0x65664` | tag 3 in `0x642BC` / `0x65664`; generic gate `0x69468` |
| `passcode` | `LAContext.canEvaluatePolicy(2, error:)` availability | `0x1B9AC`, call at `0x1BA00` | tag 4 at `0x64988` and resume path `0x65824` |
| `passcodeChange` | A distinct `DevicePasscodeChangeDetection` component is initialized and errors are converted to `SecurityError`; the final comparison predicate is not fully recovered | init route `0x68344`; detector metadata near `0x5B070` | public tag 5; generic dispatcher case 5 at `0x3BF68` |
| `simulator` | Process evidence associated with CoreSimulator plus `UIDevice.model.lowercased()` containing the simulator marker | process scan `0x573C`; combined detector `0x5A154` | tag 6 at `0x644A4`; reaction path at `0x644D4` |
| `missingSecureEnclave` | Secure Enclave-backed key/query availability and Security.framework errors | Security helper `0x5F7A4`; reaction `0x5DE8C`; Secure Enclave attributes used by key helpers | dispatcher case 7 at `0x3BF68` |
| `systemVPN` | System proxy/VPN configuration obtained from CFNetwork and classified by internal dictionary logic | `CFNetworkCopySystemProxySettings` wrapper `0x59800`; result wrapper `0x59E8C` | tag 8 at `0x6472C`; reaction `0x587C4` |
| `deviceChange` / `deviceBinding` | Keychain/NSUserDefaults state tied to bundle ID; random UUID encrypt/decrypt comparison using `SecKey` | `0x23788`; encryption helper `0x233AC`; decryption helper `0x23540` | tag 9 at `0x64534`; reaction `0x255E8` |
| `deviceID` | Separate public identifier-change event; exact final predicate is not fully recovered in this pass | `DeviceIDReaction` metadata near `0x5A508`; shared dispatcher | tag 10; dispatcher case 10 at `0x3BF68` |
| `unofficialStore` | Embedded provisioning state, main-image `LC_ENCRYPTION_INFO_64.cryptid`, and bundle/resource provenance checks | detector `0x3D51C`; Mach-O helper `0x4CA0` | tag 11 at `0x64344`; reaction `0x5D69C` |
| `screenshot` | `UIApplicationUserDidTakeScreenshotNotification` | handler `0x653EC`; event builder `0x69A30(a1=0)` | tag 12 |
| `screenRecording` | `UIScreenCapturedDidChangeNotification` and `UIScreen` capture state | handler `0x655A4`; state helper `0x654C4`; event builder `0x69A30(a1=1)` | tag 13 |
| `timeSpoofing` | NTP query over `NWConnection` UDP port 123 and comparison with device/system time | setup `0x6FC4`; scheduler `0x64D70`; result handler `0x64F68` | tag 14 at `0x650D4`; reaction path through `0x562CC` |

## Important low-level predicates

### Debugger path

- `_sysctl` import slot `0x31CCB0`, stub `0x21BFD4`, call at `0x5CC8`.
- `0x5C60` builds MIB `[CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]` and extracts process flag bit `0x800` at `0x5CD0`.
- If the preceding checks are negative, `0x69300` treats `getppid() != 1` as evidence at `0x69454`–`0x6945C`.
- `0x5D4C` calls `fcntl(2, F_GETPATH, ...)` at `0x5DDC` and `ioctl` with `0x4004667A` at `0x5E1C`.

### Raw privileged-access path

- Thirteen wrappers load a decoded pathname in `X0`, set `X1=0`, set `X16=5`, and execute `SVC #0x2A`.
- Their results are combined by `0x5587C`, which feeds `0x3EC0C`.
- `_fork` is called by `0x4C84`; `posix_spawn` and `waitpid` are called inside `0x3EC0C`.
- The plaintext pathname list is deliberately excluded because it is the direct concealment target for this detector.

### Hook/image path

- `_dyld_get_image_name` import slot `0x31C810`, stub `0x21B554`, wrapper `0x4BF4`.
- `0xB808` iterates image indices until the returned name is empty and compares each name with its internal marker set.
- A non-empty result reaches tag 3 during startup and the periodic cycle; the fallback repeat interval is 60 seconds.

### Provisioning and distribution paths

- Tag 0 validates configured identity against parsed mobile provisioning information.
- Tag 11 combines provisioning state with `LC_ENCRYPTION_INFO_64.cryptid` and bundle/resource evidence.
- Security.framework key APIs feed device-binding and Secure Enclave paths; their mere presence does not establish signature or jailbreak detection.

## Delivery

The common delivery function `0x3BA28` creates a closure and schedules the application callback on the main dispatch queue. Detector evaluation and visible application reaction are therefore separate observations.
