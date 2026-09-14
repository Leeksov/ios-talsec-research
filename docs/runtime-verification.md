# Runtime verification protocol

## Goal

Verify delivery of real public freeRASP callbacks on a controlled device without patching the SDK, changing detector return values, or hiding the state being tested.

The included probe implements `SecurityThreatHandler` and `RaspExecutionState`. It records events before applying any test-app UI response.

## What a run proves

| Observation | Valid conclusion |
|---|---|
| A journal contains a matching Swift case and `rawValue` | The SDK delivered that public event during this run |
| `onAllChecksFinished` arrives | The SDK delivered its initial completion notification; monitoring may continue |
| The app remains visible | No conclusion about detector state; the app chooses its own response |
| No callback during a short window | No conclusion; callbacks are asynchronous and some checks are periodic |

## Required metadata

Record these alongside every JSONL journal:

- device model, iOS version, jailbreak state and method;
- framework version and SHA-256;
- test app bundle ID, Team ID presence, signing/distribution mode;
- network state, VPN state, debugger state and launch method;
- start and end wall-clock times.

## Test matrix

| Run | State under test | Expected useful observations |
|---|---|---|
| A | controlled non-jailbroken physical device | baseline and integration-related events |
| B | controlled jailbreak device | `jailbreak` / `privilegedAccess` if its conditions are met |
| C | same device, no debugger attached | separates debugger state from jailbreak state |
| D | screenshot and recording actions | tags 12 and 13 independently |
| E | VPN enabled/disabled | tag 8 comparison |
| F | repeated cold launch plus foreground transition | initial versus periodic behavior |

Do not merge these scenarios into one run. A signing or distribution mismatch can independently produce `appIntegrity` or `unofficialStore`, obscuring the result being measured.

## Timing

The sample schedules an initial check set during startup and a periodic path with a fallback interval of 60 seconds. Wait for the initial completion callback, then retain at least one full fallback interval and a foreground transition before classifying an event as absent.

## Probe journaling

Each line is a JSON object with a run ID and monotonically increasing sequence. Validate it after collection:

```sh
python3 scripts/validate_observation.py rasp-observation-<run-id>.jsonl
```

The validator checks journal structure and ordering; it never asserts that a detector should or should not have fired.

## Version caveat

The official public v6.14.1 framework used by the probe has SHA-256:

```text
e209fc1d5e49757596fba63d8eeb4b4d5621b5645c5e2c1926275c6390cca2be
```

It is API/version-matched but not byte-identical to the analysed Runner sample. A probe run validates the public release behavior on that environment. Exact target-binary validation requires a controlled application that embeds the analysed framework itself.
