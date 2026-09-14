# Sources and version notes

## Primary binary evidence

| Item | Value |
|---|---|
| Source application bundle ID | `ru.dixy.release` |
| Source application version | `4.13.1+1201` |
| Source application App Store page | [id1411447398](https://apps.apple.com/app/id1411447398) |
| Binary location in application | `Runner.app/Frameworks/TalsecRuntime.framework/TalsecRuntime` |
| Analysed framework version | 6.14.1 |
| Analysed framework SHA-256 | `e5d412ae510275cd34b90e9c79d221c51a8ce046bdd49303a0e6d0aed9444ea9` |
| Architecture | arm64 |
| Minimum OS in sample Info.plist | iOS 13.0 |
| Static-analysis state | IDA auto-analysis settled with no newly added functions across two checks |

The application identity and version were read from the extracted `Runner.app/Info.plist`: `CFBundleIdentifier=ru.dixy.release`, `CFBundleShortVersionString=4.13.1`, and `CFBundleVersion=1201`.

## Official comparison material

| Source | What it establishes | What it does not establish |
|---|---|---|
| [Free-RASP-iOS v6.14.1](https://github.com/talsec/Free-RASP-iOS/releases/tag/v6.14.1) | public API and a version-matched release framework | byte identity with the analysed sample |
| [Free-RASP-iOS](https://github.com/talsec/Free-RASP-iOS) | public demo integration model | implementation of closed-source detector internals |
| [Free-RASP-Capacitor](https://github.com/talsec/Free-RASP-Capacitor) | one bridge implementation and event-caching behavior | behavior of another mobile integration such as Flutter |
| [Talsec iOS API](https://docs.talsec.app/freerasp/freerasp/integration/ios/api.md) | public config, API and callback names | exact detector implementation or ordering |
| [Talsec threat detection](https://docs.talsec.app/freerasp/freerasp/wiki/threat-detection.md) | product-level meaning of events | exact code path for the sample |

## Version mismatch rule

Version equality is not binary equality. The public v6.14.1 release and the analysed sample have different SHA-256 hashes. Every claim in [import-to-detector-map.md](import-to-detector-map.md) is derived from the analysed sample, not copied from upstream documentation.
