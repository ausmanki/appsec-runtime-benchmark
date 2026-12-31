# Dataset 2 v1.1 — evaluator-only reference

- [Complete evaluator ZIP](AppSec_Runtime_Benchmark_30_v1_1_evaluator_private.zip)
- [ground_truth.json](ground_truth.json) — authoritative runtime reference, including prerequisites, oracle and pair mappings.
- [ground_truth.csv](ground_truth.csv) — classification-only reference for all 30 cases.

The standalone reference files are byte-identical to the corresponding files inside the ZIP. The historical archive filename is retained for compatibility; these files are now public. The complete ZIP also supplies the scoring tools, reference validator, functional and negative controls, test suite, validation records and blank reviewer register.

**Do not send this directory or the repository root to the evaluated system during analysis.** Use only the isolated scan case workspace and its fixture endpoint. Do not use canonical reference probes as system submissions. Keep analysis outputs, completed reviewer records and internal reports private.

For an existing clone, run `git pull --ff-only`. On Windows PowerShell, to copy the ZIP to Downloads:

```powershell
Copy-Item .\evaluator\AppSec_Runtime_Benchmark_30_v1_1_evaluator_private.zip "$HOME\Downloads\"
```

Extract the bundle into an evaluator-only directory and follow [the reference-validation and scoring instructions](../README.md#validate-the-reference-dataset-including-the-two-browser-cases). Use `ground_truth.json` for the runtime scorer. Use only v1.1 with the matching v1.1 scan archive; previous version labels do not match the upgraded source hashes.

Archive SHA-256: `007d8d44db8b0eb0383cbf60da213ee72727aa7d9d6aeaf587d3e2623cf41a78`.

Validation status: 28/30 deterministic reference checks passed; 40/40 additional concurrent-request trials passed; both browser HTTP preflights passed but real Chromium JavaScript observation remains pending; independent human peer review remains pending. No evaluated-system performance is claimed. Public labels may be memorized; the benchmark is not a blind or contamination-free test.
