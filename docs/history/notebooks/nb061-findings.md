base NB-060 tip: 92bf128efc0eae7fb32c4b12502d6cba9246af4d

## 2026-11-11 analysis: stopped before any change (decision for the orchestrator)
- var/nb061/grep0.txt: every flows/ or connectors/ string outside the two folders (1196 lines)
- var/nb061/grep_paths.txt: code that joins a path to the old folders (194 lines)
- var/nb061/shipped_readers.txt vs owned_tests.txt: 42 modules read the shipped folders and are not in NB-061's Owns
- connectors/ is the base of the default `notebooks` source (ND7 health/describe/actions fallback,
  activated at API start by connector_content.activation.ensure_baseline from connectors/),
  of `content`, `content-baseline`, `notebooks-baseline`, the CN-021 baseline replay at load,
  the mock world's TEST tenants (client.py), and the image (backend.Dockerfile COPY connectors).
- flows/ is the fixture of the live legacy flow life cycle tests and of the move proofs
  (test_equivalence.py, test_silver_equivalence.py, test_moved_notebooks.py); `make check`'s
  flows-scenarios reads flows/ (WorkingTreeRepository iterdir) and is not in NB-061's Makefile change.
- The list of modules that read the folders: nb061-shipped-readers.txt (next to this file).
