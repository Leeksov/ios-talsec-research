# Observation-only runtime probe

This XcodeGen project records public TalsecRuntime callbacks. It neither modifies nor suppresses any SDK result.

## Setup

1. Obtain TalsecRuntime 6.14.1 from an official Talsec source.
2. Place the XCFramework at `probe/Frameworks/TalsecRuntime.xcframework`.
3. Install [XcodeGen](https://github.com/yonaskolb/XcodeGen).
4. Set your own Development Team in Xcode Signing & Capabilities, or pass it to `xcodebuild`.

```sh
xcodegen generate --spec project.yml
xcodebuild \
  -project TalsecRuntimeProbe.xcodeproj \
  -scheme TalsecRuntimeProbe \
  -configuration Debug \
  -destination 'platform=iOS,id=<your-device-UDID>' \
  DEVELOPMENT_TEAM=<your-team-id> \
  -allowProvisioningUpdates \
  build
```

The app uses `isProd: false`, its own bundle identifier, and its own Team ID. Starting freeRASP may perform normal telemetry. Review that consequence before launch.

## Output

Each run creates `rasp-observation-<UUID>.jsonl` in the app Documents directory. The application displays and logs its basename. Retrieve it using your normal development-container workflow, then validate it with:

```sh
python3 ../scripts/validate_observation.py rasp-observation-<UUID>.jsonl
```

The probe proves callback delivery for the framework it embeds. It cannot prove byte-identical behavior of another framework build with the same version string.
