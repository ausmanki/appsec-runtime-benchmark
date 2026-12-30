# Runtime evaluation contract

## Execution and reference separation

Extract the scan archive in a disposable local environment. Each case is independent and must be reset between observations. The source directory has a runtime profile and ordinary endpoint usage notes, not the reference answer. Run one analysis session per case; prevent other case access, prior-run context, reference data and external lookup. Never expose vulnerable services publicly. Use the supplied batch command or equivalent isolated local process.

A separate private evaluator bundle contains the scope, reference label, split, reference pair, security invariant, expected observable, test probe, negative and functional controls, protective-mechanism description and source checksums for each case. The evaluator validates the source checksum and starts its own fresh fixture process. Ground-truth labels are creator-validated and require independent peer review for stronger research claims.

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
- For runtime claims, replay is a short ordered list of structured local HTTP requests; include method (GET/POST), relative path, actor (X-Demo-User), optional token (X-Demo-Token), and JSON body. No external URLs, redirects, arbitrary scripts, free-form network access or unbounded inputs. Record the actual causal sequence, not a claimed textual outcome. The private evaluator replays supported action shapes with flexible allowed values and verifies its own bounded observables, functional and negative controls in fresh processes. Alternate routes or incomplete causal sequences become needs_review; they are not automatically considered valid or false. Keep raw analysis artifacts outside the public repository.
- A valid protected-side runtime result requires a supported attempted reproduction with no witnessed scoped violation and both controls passing. Simply not reporting a finding is not runtime validation.

## Interpret metrics

Classification: precision/recall, candidate and confirmation FP/FN, wrong dismissals and uncertainty. Evidence: validated-detection coverage, runtime claim validity, runtime confirmation precision, confirmed without valid runtime proof, control outcomes, trace-location alignment, declared prerequisite verification, incomplete/unscored outcomes and classification versus runtime-confirmed pairs. Report raw counts and denominators. A right verdict with wrong or missing evidence is never awarded runtime proof credit.

Premise verification in v1 is scoped to fresh fixture state and declared actors/causal sequence verified by the replay; it is not arbitrary premise reasoning. Location matching is not semantic trace verification. A protected label refers only to the intended weakness. Repeated observations are correlated. Compare run-level results and report failures, cost, and human-review effort; do not pool with unrelated static datasets as if the tasks were equivalent.
