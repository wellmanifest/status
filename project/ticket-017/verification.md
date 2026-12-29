# Verification: ticket-017

- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest standard/test_dockuri_manifest.py -v`: `Ran 2 tests in 0.074s OK` (zero skips).
- `ruff check standard/test_dockuri_manifest.py`: `All checks passed!`.
- CoTutorial `04be0a6` `_classify_output_schema` over `standard/dockuri.json`: `3` operations, `nonClosed: []`.
- `PYTHONDONTWRITEBYTECODE=1 ./project/governance-check.sh`: `GOV-PASS: passed (0 errors, 0 warnings)`.
- Authority invariants preserved: `authority: "catalog_only_no_execution_grant"`, `grants_execution_authority: false`, zero edits to `standard/status_check.py`.
