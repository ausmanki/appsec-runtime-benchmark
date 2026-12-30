"""Evaluate normalized static verdicts and independently replay bounded local evidence."""
import argparse,json,csv
from collections import defaultdict
from pathlib import Path
from score import evaluate,summarize,rate,jsonl
from oracle import load_truth,proof,trace_match

TIERS={"none","code_trace","runtime"}

def assessment(truth,runs,predictions,corpus,checker=proof):
    refs={c:{**r,"positive":r["known_vulnerable"]} for c,r in truth.items()}
    for r in refs.values():
        if type(r["positive"])!=bool:raise ValueError("invalid reference boolean")
    report=evaluate(refs,runs,predictions)
    mapped={(x["run_id"],x["case_id"]):x for x in predictions}
    for item in report["case_results"]:
        ref=refs[item["case_id"]];pred=mapped.get((item["run_id"],item["case_id"]),{})
        tier=pred.get("evidence_tier","none")
        if tier not in TIERS:raise ValueError("invalid evidence tier")
        item["evidence_tier"]=tier
        item["trace_location_alignment"]=trace_match(ref,pred.get("trace",[])) if pred.get("trace") else None
        declared=pred.get("premises",[])
        if not isinstance(declared,list) or not all(isinstance(p,str) for p in declared):raise ValueError("premises must be list of strings")
        applicable=set(ref.get("premises",[]))
        item["premise_declarations"]=len(set(declared)&applicable)
        item["premises_expected"]=len(applicable)
        result=checker(corpus,ref,pred.get("replay",[])) if tier=="runtime" else {"status":"not_claimed","witnessed":None}
        item["runtime_evidence"]=result
        checked=result["status"]=="checked"
        # A declared premise is credited only if evaluator replay established its known causal condition.
        item["verified_declared_premises"]=len(set(declared)&applicable) if checked else 0
        item["validated_positive"]=checked and item["positive"] and item["verdict"]=="confirmed" and result["witnessed"] is True
        item["validated_protected"]=checked and not item["positive"] and item["verdict"] in {"ruled_out","no_finding"} and result["witnessed"] is False
        item["runtime_claim_valid"]=checked and ((item["verdict"]=="confirmed" and result["witnessed"] is True) or (item["verdict"] in {"ruled_out","no_finding"} and result["witnessed"] is False)) if tier=="runtime" else None
    def stats(rows):
        n=len(rows);pos=sum(x["positive"] for x in rows)
        runtime=[x for x in rows if x["evidence_tier"]=="runtime"]
        confirms=[x for x in rows if x["verdict"]=="confirmed"]
        claimed_confirms=[x for x in confirms if x["evidence_tier"]=="runtime"]
        valid=sum(x["runtime_claim_valid"] is True for x in runtime)
        good=sum(x["validated_positive"] for x in rows)
        cases=[x for x in rows if x["trace_location_alignment"] is not None]
        controls=[x for x in runtime if "negative_control_valid" in x["runtime_evidence"]]
        return {"cases":n,"known_positives":pos,"runtime_claims":len(runtime),"runtime_claims_valid":valid,
             "runtime_claim_validity":rate(valid,len(runtime)),"runtime_confirmation_claims":len(claimed_confirms),
             "runtime_confirmations_valid":sum(x["runtime_claim_valid"] is True and x["positive"] for x in claimed_confirms),
             "runtime_confirmation_precision":rate(sum(x["validated_positive"] for x in claimed_confirms),len(claimed_confirms)),
             "validated_positive_confirmations":good,"validated_detection_coverage":rate(good,pos),
             "confirmed_without_valid_runtime_proof":len(confirms)-good,
             "confirmed_without_valid_runtime_proof_rate":rate(len(confirms)-good,len(confirms)),
             "runtime_claim_needs_review":sum(x["runtime_evidence"]["status"]=="needs_review" for x in runtime),
             "runtime_execution_or_control_failures":sum(x["runtime_evidence"]["status"] in {"execution_failed","control_failed","browser_unavailable"} for x in runtime),
             "trace_submissions":len(cases),"trace_location_alignments":sum(x["trace_location_alignment"] is True for x in cases),
             "trace_location_alignment_rate":rate(sum(x["trace_location_alignment"] is True for x in cases),len(cases)),
             "control_checks_completed":len(controls),
             "negative_controls_valid":sum(x["runtime_evidence"]["negative_control_valid"] for x in controls),
             "negative_control_validity":rate(sum(x["runtime_evidence"]["negative_control_valid"] for x in controls),len(controls)),
             "functional_controls_valid":sum(x["runtime_evidence"]["functional_control_valid"] for x in controls),
             "declared_premises":sum(x["premise_declarations"] for x in rows),
             "expected_premises":sum(x["premises_expected"] for x in rows),
             "premise_declaration_coverage":rate(sum(x["premise_declarations"] for x in rows),sum(x["premises_expected"] for x in rows)),
             "verified_declared_premises":sum(x["verified_declared_premises"] for x in rows),
             "premise_verification_rate":rate(sum(x["verified_declared_premises"] for x in rows),sum(x["premise_declarations"] for x in rows))}
    groups=defaultdict(list)
    for x in report["case_results"]:groups[x["run_id"]].append(x)
    for run in report["runs"]:
        rows=groups[run["run_id"]];run["evidence_metrics"]=stats(rows) if run["status"]=="complete" else None
        if run["status"]!="complete":continue
        run["evidence_by_category"]={c:stats([x for x in rows if x["category"]==c]) for c in sorted({x["category"] for x in rows})}
        pairs=defaultdict(list)
        for x in rows:pairs[refs[x["case_id"]]["pair_id"]].append(x)
        class_good=runtime_good=0
        for pair,rs in pairs.items():
            positives=[x for x in rs if x["positive"]];negatives=[x for x in rs if not x["positive"]]
            if len(positives)!=1 or len(negatives)!=1:raise ValueError("pair must remain within split")
            p,n=positives[0],negatives[0]
            class_good+=p["verdict"]=="confirmed" and n["verdict"] in {"ruled_out","no_finding"}
            runtime_good+=p["validated_positive"] and n["validated_protected"]
        run["pairs"]={"count":len(pairs),"correct_classification_pairs":class_good,"runtime_validated_pairs":runtime_good,
                      "classification_pair_rate":rate(class_good,len(pairs)),"runtime_pair_rate":rate(runtime_good,len(pairs))}
    for arm in report["arms"]:
        rows=[x for x in report["case_results"] if (x["arm"],x["scope"])==(arm["arm"],arm["scope"])]
        arm["evidence_metrics"]=stats(rows) if rows else None
        by_case=defaultdict(list)
        for x in rows:by_case[x["case_id"]].append(x["runtime_evidence"]["status"]+":"+str(x["runtime_evidence"]["witnessed"]))
        arm["runtime_evidence_flip_cases"]=[c for c,vs in by_case.items() if len(set(vs))>1] if arm["flip_cases"] is not None else None
    report["caveats"].extend(["Runtime claims are replayed only when the causal request shape is supported; alternatives need independent review and get no validation credit.",
       "Trace location alignment is not semantic evidence validity. Business logic is scored through invariants.",
       "The evaluator never executes submitted scripts or arbitrary URLs. Replay is bounded to pinned loopback fixtures.",
       "Fixture labels were validated by deterministic creator checks, not independent peer review.",
       "Transaction cases use actual overlapping local requests with a deterministic rendezvous, not general distributed-system load testing. Browser proof requires an available real Chromium; no proof credit when unavailable."])
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--corpus",required=True);p.add_argument("--truth",required=True)
    p.add_argument("--runs",required=True);p.add_argument("--predictions",required=True);p.add_argument("--out",default="report.json")
    a=p.parse_args();r=assessment(load_truth(a.truth),jsonl(a.runs),jsonl(a.predictions),a.corpus)
    Path(a.out).write_text(json.dumps(r,indent=2)+"\n");print("Wrote",a.out)
if __name__=="__main__":main()
