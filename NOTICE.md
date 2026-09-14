# Notice

This repository contains independent static-analysis notes, an observation-only test scaffold, and — since 2026-09-14 — the decoded indicator corpus and a reference detection-bypass tweak for the analysed sample. The tweak targets the specific checkpoints documented here; it is published for research reproducibility, not as a general-purpose evasion tool.

TalsecRuntime, freeRASP, and related marks belong to their respective owners. The included probe uses only the public freeRASP API and must be configured with a framework obtained from an official source by the person running it. The tweak's fishhook vendoring carries its upstream license (`tweak/fishhook/`).

The analysis and the tweak are specific to the sample hash listed in the documentation. Conclusions should not be transferred to another TalsecRuntime build without re-validation.
