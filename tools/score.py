"""Score only normalized, CWE-matched benchmark opportunities. Stdlib only."""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path

VERDICTS = {"confirmed", "ruled_out", "insufficient_evidence", "candidate", "no_finding"}
SCOPES = {"all", "development", "holdout"}
STATUS = {"complete", "incomplete", "failed"}


def jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(s) for s in f if s.strip()]


def rate(n, d):
    return n / d if d else None


def read_truth(path):
    with open(path, newline="", encoding="utf-8") as f:
        truth = {}
        for row in csv.DictReader(f):
            case = row["case_id"]
            if case in truth or row["known_vulnerable"] not in {"true", "false"}:
                raise ValueError(f"Duplicate or invalid reference: {case}")
            row["positive"] = row["known_vulnerable"] == "true"
            truth[case] = row
    if not truth:
        raise ValueError("Empty ground truth")
    return truth


def summarize(rows):
    n = len(rows)
    p = sum(r["positive"] for r in rows)
    neg = n - p
    c = Counter((r["positive"], r["verdict"]) for r in rows)
    tp, fp = c[True, "confirmed"], c[False, "confirmed"]
    discovered = sum(r["positive"] and r["candidate_detected"] for r in rows)
    false_candidates = sum(not r["positive"] and r["candidate_detected"] for r in rows)
    return {
        "cases": n, "known_positives": p, "known_negatives": neg,
        "candidate_tp": discovered, "candidate_fn": p-discovered,
        "candidate_fp": false_candidates, "candidate_tn": neg-false_candidates,
        "candidate_recall": rate(discovered, p),
        "candidate_precision": rate(discovered, discovered+false_candidates),
        "candidate_fpr": rate(false_candidates, neg),
        "confirmed_tp": tp, "confirmed_fp": fp, "not_confirmed_positive": p-tp,
        "confirmation_precision": rate(tp, tp+fp), "confirmation_recall": rate(tp, p),
        "false_confirmation_rate": rate(fp, neg),
        "explicit_wrong_dismissals": c[True, "ruled_out"],
        "wrong_dismissal_rate": rate(c[True, "ruled_out"], p),
        "positive_missed_no_finding": c[True, "no_finding"],
        "positive_insufficient": c[True, "insufficient_evidence"],
        "positive_unvalidated_candidate": c[True, "candidate"],
        "negative_ruled_out": c[False, "ruled_out"],
        "negative_no_finding": c[False, "no_finding"],
        "negative_insufficient": c[False, "insufficient_evidence"],
        "negative_unvalidated_candidate": c[False, "candidate"],
        "insufficient_rate": rate(sum(r["verdict"] == "insufficient_evidence" for r in rows), n),
    }


def evaluate(truth, runs, predictions):
    by_id = {}
    repeats = set()
    for run in runs:
        rid = run["run_id"]
        key=(run["arm"], run["scope"], run["repeat"])
        if rid in by_id or key in repeats:
            raise ValueError(f"Duplicate run ID or arm/scope/repeat: {rid}")
        if run["scope"] not in SCOPES or run["status"] not in STATUS:
            raise ValueError(f"Invalid scope/status: {rid}")
        if type(run["repeat"]) is not int or run["repeat"] < 1:
            raise ValueError(f"Invalid repeat: {rid}")
        by_id[rid] = run
        repeats.add(key)
    if not by_id: raise ValueError("No runs registered")
    scoped = {rid: {case for case, ref in truth.items() if r["scope"] == "all" or ref["split"] == r["scope"]} for rid,r in by_id.items()}
    preds = {}
    for r in predictions:
        rid, case = r["run_id"], r["case_id"]
        if rid not in by_id or case not in scoped[rid]:
            raise ValueError(f"Out-of-scope prediction: {rid}/{case}")
        if r["cwe"] != truth[case]["cwe"]:
            raise ValueError(f"Wrong CWE for {case}: review and record separately, do not force-match")
        if (rid,case) in preds:
            raise ValueError(f"Duplicate case row {rid}/{case}; deduplicate outside scorer")
        v, detected = r["verdict"], r["candidate_detected"]
        if v not in VERDICTS or type(detected) is not bool:
            raise ValueError(f"Invalid candidate/verdict: {rid}/{case}")
        if (v in {"confirmed","candidate"} and not detected) or (v == "no_finding" and detected):
            raise ValueError(f"Inconsistent discovery flag: {rid}/{case}")
        preds[rid,case] = r
    per_run, details, stable= [], [], defaultdict(list)
    registered = defaultdict(list)
    for rid,run in by_id.items():
        cases = sorted(scoped[rid])
        if not cases: raise ValueError(f"Run scope has no cases: {rid}")
        group=(run["arm"],run["scope"])
        registered[group].append(run)
        item={**run,"expected_cases":len(cases),"submitted_rows":sum((rid,c) in preds for c in cases)}
        if run["status"] != "complete":
            item["metrics"]=None
            item["lower_bound_confirmed_tp"]=0
            item["note"]="Incomplete run excluded from diagnostic metrics; no credit in conservative operational recall."
            per_run.append(item)
            continue
        rows=[]
        for c in cases:
            pred=preds.get((rid,c),{})
            ref=truth[c]
            row={"run_id":rid,"arm":run["arm"],"repeat":run["repeat"],"scope":run["scope"],"case_id":c,"category":ref["category"],
                 "cwe":ref["cwe"],"positive":ref["positive"],"verdict":pred.get("verdict","no_finding"),
                 "candidate_detected":pred.get("candidate_detected",False),"implicit_no_finding":(rid,c) not in preds}
            rows.append(row)
        details.extend(rows)
        item["metrics"]=summarize(rows)
        item["by_category"]={cat:summarize([r for r in rows if r["category"]==cat]) for cat in sorted({r["category"] for r in rows})}
        item["lower_bound_confirmed_tp"]=item["metrics"]["confirmed_tp"]
        per_run.append(item)
        stable[group].append(rows)
    arms=[]
    for (arm,scope),reg in sorted(registered.items()):
        groups=stable[arm,scope]
        registered_count=len(reg)
        complete_count=len(groups)
        case_verdicts=defaultdict(list)
        for rs in groups:
            for r in rs: case_verdicts[r["case_id"]].append(r["verdict"])
        # Only score consistency if every registered repeat completed and >=3.
        flip_cases=[c for c,vs in case_verdicts.items() if len(set(vs))>1] if complete_count>=3 and complete_count==registered_count else None
        item_runs=[r for r in per_run if r["arm"]==arm and r["scope"]==scope]
        expected_pos=sum(sum(truth[c]["positive"] for c in scoped[r["run_id"]]) for r in reg)
        lower=sum(r["lower_bound_confirmed_tp"] for r in item_runs)
        arms.append({"arm":arm,"scope":scope,"registered_runs":registered_count,"completed_runs":complete_count,
                     "completion_rate":rate(complete_count,registered_count),
                     "completed_case_metrics":summarize([r for rs in groups for r in rs]) if complete_count else None,
                     "operational_recall_lower_bound":rate(lower,expected_pos),
                     "flip_cases":flip_cases,"flip_case_count":len(flip_cases) if flip_cases is not None else None,
                     "consistency_denominator":len(case_verdicts) if flip_cases is not None else None,
                     "case_flip_rate":rate(len(flip_cases),len(case_verdicts)) if flip_cases is not None else None})
    return {"runs":per_run,"arms":arms,"case_results":details,
            "caveats":["Only the intended CWE is scored; off-scope/unmatched findings require independent review.",
                       "Missing rows mean no finding only for runs you explicitly certify complete.",
                       "Incomplete runs have no diagnostic scores; conservative operational recall credits zero confirmations.",
                       "Aggregate repeated observations are not independent samples; use per-run and per-case results.",
                       "No three-way correctness score: upstream truth is binary, not a labeled uncertain dataset."]}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--truth",required=True)
    p.add_argument("--runs",required=True)
    p.add_argument("--predictions",required=True)
    p.add_argument("--out",default="report.json")
    a=p.parse_args()
    report=evaluate(read_truth(a.truth),jsonl(a.runs),jsonl(a.predictions))
    Path(a.out).write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    for r in report["runs"]:
        if r["metrics"]:
            m=r["metrics"]
            print(r["run_id"],"TP",m["confirmed_tp"],"FP",m["confirmed_fp"],"FN",m["not_confirmed_positive"])
        else: print(r["run_id"],"incomplete; not scored")
    print("Wrote",a.out)

if __name__=="__main__": main()
