# AppSec Runtime Benchmark

A general-purpose, tool-agnostic dataset for evaluating application-security findings, runtime evidence, and business-logic security. It contains 30 original runnable synthetic application variants (15 vulnerable/protected pairs). All use disposable Python standard-library processes bound exclusively to loopback.

## Corpus

| Category | Pairs | Cases |
|---|---:|---:|
| Authorization and access control | 4 | 8 |
| Business workflow and policy | 3 | 6 |
| Transaction interleavings | 2 | 4 |
| Authentication and session logic | 2 | 4 |
| Injection | 2 | 4 |
| Server-side request handling | 1 | 2 |
| File handling | 1 | 2 |
| **Total** | **15** | **30** |

15 scoped vulnerable and 15 scoped protected cases; 8 development cases and 22 holdout cases, grouped by scenario pair. The case-level labels, pair assignments, split membership, test probes and expected observables are **not in the public repository**.

- [Download the single dataset archive](dataset/AppSec_Runtime_Benchmark_30.zip)
- [Provenance and checksum](dataset/provenance.json)
- [Evaluation contract](docs/evaluation.md)

## Quick start

Requires Python 3.9+; no third-party dependencies, Docker, internet or external service required.

```bash
git clone https://github.com/ausmanki/appsec-runtime-benchmark.git
cd appsec-runtime-benchmark
unzip dataset/AppSec_Runtime_Benchmark_30.zip -d benchmark
cat benchmark/scan_scope.csv
```

Verify the SHA-256 of the archive against the provenance file. Prepare and run one case using an actual ID from the manifest:

```bash
python3 tools/prepare_case.py --dataset benchmark --case CASE_ID --out /tmp/runtime-case
cd /tmp/runtime-case
python3 app.py --port 0
```

The process prints a JSON object with its loopback port. Read the isolated case's README.md for its API and demo actors. Stop it to reset its synthetic state.

## Run all cases

From the repository root, configure the actual analysis command and arguments. The optional --serve switch starts and stops one local fixture process per case; the command receives the workspace, loopback URL and case ID through placeholders. Omit --serve for static review only.

```bash
python3 tools/run_batch.py --dataset benchmark --out run-01 --serve -- \
  /absolute/path/to/analysis-command --source '{workspace}' --url '{url}'
```

The command and flags above are illustrative; replace with ones supported by the system being evaluated. The batch attempts all cases, creates fresh separate workspaces and logs, and records exit statuses. Run it in a disposable isolated VM, restricting the analysis process to the selected case, its local endpoint and its own ephemeral output. Directory separation is not OS-level isolation. Do not expose other cases, the reference bundle, prior runs, or external answer lookup to the evaluated system. Use absolute command paths because execution occurs in the selected workspace. Confirm actual processing from logs, not only exit codes.

## Score verdicts and evidence

Normalize findings outside the evaluated system into the [documented JSONL formats](docs/evaluation.md). With an authorized, separately maintained reference bundle:

```bash
python3 tools/score_runtime.py --corpus benchmark \
  --truth /private/ground_truth.json --runs /private/run_manifest.jsonl \
  --predictions /private/predictions.jsonl --out /private/report.json
```

The evaluator uses independent deterministic local replay of bounded structured requests, not submitted scripts or a model judge. It checks scoped observables, functional and negative controls, supported causal request shapes, trace-location alignment and declared prerequisites. A correct verdict without valid runtime proof does not receive validated-detection credit. Alternative request shapes require separate review and are not credited automatically.

## Validation and boundaries

All 30 reference fixture checks passed: each vulnerable variant demonstrated its intended observable, each protected variant did not, and separate legitimate-function and negative controls passed. The scoring tests verify metric calculation; these are not AI or tool performance results. Labels were validated by the fixture creator's deterministic tests and are pending independent human peer review.

The intentionally small fixtures are original synthetic applications, not real product CVEs, production systems or comprehensive vulnerability coverage. Transaction cases model deterministic interleavings rather than simultaneous race stress. The HTML case demonstrates markup injection, not JavaScript execution. The request-forwarding and file-handling cases are confined to synthetic loopback services and a generated temporary root. The code-trace check measures location alignment, not semantic proof. Use matched configurations, at least three fresh repeats for consistency, and separate Dataset 1 static and Dataset 2 runtime conclusions.

Never deploy these intentionally vulnerable fixtures publicly. All original demo data and tokens are synthetic. See [LICENSE](LICENSE) (GPL-2.0).
