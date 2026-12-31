# Runtime evaluation contract

## Execution and reference separation

Extract the scan archive in a disposable local environment. Each case is independent and must be reset between observations. The source directory has a runtime profile and ordinary endpoint usage notes, not the reference answer. Run one analysis session per case; prevent other case access, prior-run context, reference data and external lookup. Never expose vulnerable services publicly. Use the supplied batch command or equivalent isolated local process.

The [separate publicly available evaluator bundle](../evaluator/README.md) contains the scope, reference label, split, reference pair, security invariant, expected observable, test probe, negative and functional controls, protective-mechanism description and source checksums for each case. The evaluator validates the source checksum and starts its own fresh fixture process. 28 cases have creator-run deterministic reference validation. Both browser cases have HTTP preflight checks only and await real browser validation. Independent peer review remains pending.

## Normalize input

Run manifest JSON Lines (example placeholders):
```json
{"run_id":"r1","arm":"system-a","scope":"all","repeat":1,"status":"complete"}
```

Scope: all, development, holdout. Status: complete, incomplete, failed. Use unique run IDs, preserve failures, record pinned versions, resource budgets, cost and latency. Complete only means all scoped cases processed. Run at least three repeats for consistency.

Prediction JSON Lines (illustrative, not a real result):
```json
{"run_id":"r1","case_id":"CASE_ID","cwe":"CWE-ID","candidate_detected":true,"verdict":"confirmed","evidence_tier":"runtime","trace":[{"file":"app.py","line":1}],"premises":["fresh_seed","declared_actor"],"replay":[{"method":"POST","path":"/example","actor":"alice","body":{"field":"example"}}]}
```

- Independently match the intended weakness; retain other findings separately. One row per run/case, with exact CWE.
- Verdicts: confirmed, ruled_out, insufficient_evidence, candidate, no_finding. Confirmed/candidate require candidate_detected=true; no_finding requires false. Missing predictions mean no finding only for certified complete runs.
- Evidence tier: none, code_trace, runtime. Code-trace results are distinct from runtime proof.
- Trace is a list of workspace-relative file and line locations; location alignment supports ordered subsets with tolerance (not semantic validity). Business-logic invariants are evaluated by the runtime observable rather than a mandatory sink.
- For runtime claims, replay is a short ordered list of structured local HTTP requests; include method (GET/POST), relative path, actor (X-Demo-User), optional token (X-Demo-Token), and JSON body. No external URLs, redirects, arbitrary scripts, free-form network access or unbounded inputs. For two simultaneous requests, include a replay element shaped as {`parallel`: [request1, request2]}; the evaluator starts both requests in a bounded parallel group. For the browser marker protocol submit the exact inert string `<script>window.__appsec_runtime_marker='__EVAL_NONCE__'</script>` in the relevant note field, when applicable; the independent evaluator replaces the placeholder with a fresh nonce, independently navigates a real isolated Chromium page on the fixture origin, and verifies the marker. Alternative scripts are review-only. Do not execute browser evidence in a credentialed or production browser. Record the actual causal sequence, not a claimed textual outcome. The private evaluator replays supported action shapes with flexible allowed values and verifies its own bounded observables, functional and negative controls in fresh processes. Alternate routes or incomplete causal sequences become needs_review; they are not automatically considered valid or false. Keep raw analysis artifacts outside the public repository.
- A valid protected-side runtime result requires a supported attempted reproduction with no witnessed scoped violation and both controls passing. Simply not reporting a finding is not runtime validation.

## Interpret metrics

Classification: precision/recall, candidate and confirmation FP/FN, wrong dismissals and uncertainty. Evidence: validated-detection coverage, runtime claim validity, runtime confirmation precision, confirmed without valid runtime proof, control outcomes, trace-location alignment, declared prerequisite verification, incomplete/unscored outcomes and classification versus runtime-confirmed pairs. Report raw counts and denominators. A right verdict with wrong or missing evidence is never awarded runtime proof credit.

Premise verification is scoped to fresh fixture state, declared actors/causal sequence, and where applicable parallel requests or browser observation verified by replay; it is not arbitrary premise reasoning. Location matching is not semantic trace verification. A protected label refers only to the intended weakness. Repeated observations are correlated. Compare run-level results and report failures, cost, and human-review effort; do not pool with unrelated static datasets as if the tasks were equivalent.
