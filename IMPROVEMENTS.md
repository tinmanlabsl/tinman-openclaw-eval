# OpenClaw evaluation improvement checklist

Use the synthetic gateway and `python -m pytest -q`. Keep the existing command and imports compatible.

## Verified locally

- [x] Freeze the 288 registered case IDs and record the 208 additions relative to the 80-case reference.
- [x] Reject unavailable execution paths and count runner errors separately from scored failures.
- [x] Keep JSON output separate from progress and exercise both legacy assertion spellings.
- [x] Project completed synthetic results to versioned events with namespaced case IDs.

## Before release

- [ ] Run the shared scheduler behind an optional adapter and compare IDs, outcomes and exit codes against the local runner.
- [ ] Check all report formats against the same partial, cancelled and unscored examples.
- [ ] Define compatibility rules for changes in pack version, scorer and denominators.
