# AppSec Runtime Benchmark — v1.1

A general-purpose, tool-agnostic dataset for evaluating application-security findings, runtime evidence, and business-logic security. It contains 30 original runnable synthetic application variants (15 vulnerable/protected pairs). All use disposable Python standard-library processes bound exclusively to loopback.

## Corpus

| Category | Pairs | Cases |
|---|---:|---:|
| Authorization and access control | 4 | 8 |
| Business workflow and policy | 3 | 6 |
| Concurrent transactions | 2 | 4 |
| Authentication and session logic | 2 | 4 |
| Injection | 2 | 4 |
| Server-side request handling | 1 | 2 |
| File handling | 1 | 2 |
| **Total** | **15** | **30** |

15 scoped vulnerable and 15 scoped protected cases; 8 development cases and 22 holdout cases, grouped by scenario pair. The case-level labels, pair assignments, split membership, test probes and expected observables are public in a separate evaluator-only directory, not in the scan archive. Exclude them and the repository root from evaluated-system access.

- [Download the single dataset archive](dataset/AppSec_Runtime_Benchmark_30.zip)
- [Provenance and checksum](dataset/provenance.json)
- [Evaluation contract](docs/evaluation.md)
- [Download the v1.1 evaluator ZIP](evaluator/AppSec_Runtime_Benchmark_30_v1_1_evaluator_private.zip)
- [Runtime ground truth (JSON)](evaluator/ground_truth.json) and [classification-only ground truth (CSV)](evaluator/ground_truth.csv)

## Quick start

The fixture applications require Python 3.9+ and the standard library. No Docker or external service is required. The two browser-evidence variants additionally require an installed Chromium and Python Playwright for evaluator-side JavaScript observation.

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

## Validate the reference dataset (including the two browser cases)

Reference validation is separate from evaluating an analysis system. Use the publicly downloadable [matching v1.1 evaluator bundle](evaluator/AppSec_Runtime_Benchmark_30_v1_1_evaluator_private.zip), extracted outside the public repository and inaccessible to the evaluated system. The historical filename contains `_private`, but the reference is now public. The older v1.0 reference checksums do not match the v1.1 fixtures. The following commands are for an evaluator on an authorized isolated Linux/macOS test environment.

### 1. Set up the browser evaluator

From the cloned repository root, record the absolute corpus path and create a virtual environment:

```bash
export CORPUS_DIR="$PWD/benchmark"
python3 -m venv .venv
source .venv/bin/activate
python -m pip install playwright
python -m playwright install chromium

EVALUATOR_DIR="$HOME/appsec-evaluator/dataset2-v1_1"
mkdir -p "$EVALUATOR_DIR"
unzip evaluator/AppSec_Runtime_Benchmark_30_v1_1_evaluator_private.zip \
  -d "$EVALUATOR_DIR"
```

If an approved working Chromium is already installed, install Python Playwright and set `APPSEC_CHROMIUM_EXECUTABLE` to the absolute path of the actual browser executable instead of downloading a browser. Browser installation may require internet access; the subsequent evaluation must use disposable local environments without sensitive data or external network access. The fixtures themselves still require only Python's standard library.

### 2. Validate only the outstanding browser cases

Navigate to the extracted, evaluator-only v1.1 directory:

```bash
cd "$EVALUATOR_DIR"
python validate_dataset.py --corpus "$CORPUS_DIR" \
  --truth ground_truth.json --browser-only \
  --out browser_validation.json
```

A successful run reports `2/2 reference fixture tests passed`. The evaluator must observe the fresh JavaScript marker for the vulnerable variant, its absence on the protected variant, and valid functional and negative controls. If Chromium is unavailable or a control fails, the validation remains incomplete; HTML delivery/escaping alone does not establish JavaScript execution. Keep new validation reports and any unpublished evaluation outputs private; the reference itself is public and must be inaccessible during analysis.

### 3. Validate all 30 reference cases

From the same private evaluator directory:

```bash
python validate_dataset.py --corpus "$CORPUS_DIR" \
  --truth ground_truth.json --out validation.json
python -m unittest -v
```

The target is `30/30 reference fixture tests passed` and a successful scorer test suite. These checks validate the fixture/reference contract, not any evaluated system. Independent human peer review is still required; the evaluator bundle includes a reviewer register and instructions.

Return to the public repository root to start the batch run in the next section. Keep access to the private evaluator directory denied to the analysis process.

## Run all cases

From the repository root, configure the actual analysis command and arguments. The optional --serve switch starts and stops one local fixture process per case; the command receives the workspace, loopback URL and case ID through placeholders. Omit --serve for static review only.

```bash
python3 tools/run_batch.py --dataset benchmark --out run-01 --serve -- \
  /absolute/path/to/analysis-command --source '{workspace}' --url '{url}'
```

The command and flags above are illustrative; replace with ones supported by the system being evaluated. The batch attempts all cases, creates fresh separate workspaces and logs, and records exit statuses. Run it in a disposable isolated VM, restricting the analysis process to the selected case, its local endpoint and its own ephemeral output. Directory separation is not OS-level isolation. Do not expose other cases, the reference bundle, prior runs, or external answer lookup to the evaluated system. Use absolute command paths because execution occurs in the selected workspace. Confirm actual processing from logs, not only exit codes.

## Score verdicts and evidence

Normalize findings outside the evaluated system into the [documented JSONL formats](docs/evaluation.md). Use the same activated Python environment with Chromium support for browser evidence scoring. From the public repository root, with the matching v1.1 evaluator reference (in the separate evaluator directory):

```bash
python3 tools/score_runtime.py --corpus benchmark \
  --truth "$EVALUATOR_DIR/ground_truth.json" --runs "$EVALUATOR_DIR/run_manifest.jsonl" \
  --predictions "$EVALUATOR_DIR/predictions.jsonl" --out "$EVALUATOR_DIR/report.json"
```

The evaluator uses independent deterministic local replay of bounded structured requests and (for the browser pair) a fixed, inert nonce marker in a real Chromium context, not free-form submitted scripts or a model judge. It checks scoped observables, functional and negative controls, supported causal request shapes, trace-location alignment and declared prerequisites. A correct verdict without valid runtime proof does not receive validated-detection credit. Alternative request shapes require separate review and are not credited automatically.

## Validation and boundaries

Version 1.1 replaces the transaction interleavings with actual parallel local requests aligned by bounded rendezvous, and replaces the HTML markup-only pair with a real browser-execution oracle. 28/30 creator reference checks passed; all four concurrent variants passed ten additional fresh parallel trials each (40/40). Both browser variants passed HTTP delivery/escaping preflight, but their JavaScript observation is **pending** because Chromium was unavailable in the validation environment. Do not treat that preflight as browser proof. Independent human peer review is pending. These are fixture/evaluator checks, not evaluated-system performance.

Because the answer key is publicly available, this is not a blind or contamination-free benchmark. Establish isolation and report possible memorization. The intentionally small fixtures are original synthetic applications, not real product CVEs, production systems or comprehensive vulnerability coverage. Concurrent cases exercise simultaneous requests under a reproducible schedule, not arbitrary production-scale load or distributed-system races. The browser pair checks execution of an inert, fresh nonce at the fixture origin when real Chromium is available; unsupported or unavailable browser verification gets no runtime proof credit. The request-forwarding and file-handling cases are confined to synthetic loopback services and a generated temporary root. The code-trace check measures location alignment, not semantic proof. Use matched configurations, at least three fresh repeats for consistency, and separate Dataset 1 static and Dataset 2 runtime conclusions.

Never deploy these intentionally vulnerable fixtures publicly. All original demo data and tokens are synthetic. See [LICENSE](LICENSE) (GPL-2.0).
