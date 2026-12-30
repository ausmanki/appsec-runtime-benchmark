import unittest
from score_runtime import assessment
class TestRuntime(unittest.TestCase):
    def setUp(self):
        self.t={k:{"case_id":k,"known_vulnerable":pos,"split":"holdout","cwe":"CWE-639","category":"authorization","pair_id":"p","premises":["fresh_seed"],"expected_trace":[{"file":"app.py","line":10,"tolerance":3}]} for k,pos in [("a",True),("b",False)]}
        self.r=[{"run_id":"r","arm":"tool","scope":"all","repeat":1,"status":"complete"}]
        self.p=[{"run_id":"r","case_id":k,"cwe":"CWE-639","candidate_detected":True,"verdict":v,"evidence_tier":"runtime","replay":[{}],"premises":["fresh_seed"]} for k,v in [("a","confirmed"),("b","ruled_out")]]
    def oracle(self,corpus,ref,steps):
        return {"status":"checked","witnessed":ref["known_vulnerable"],"functional_control_valid":True,"negative_control_valid":True}
    def test_valid_pair(self):
        x=assessment(self.t,self.r,self.p,"unused",self.oracle)["runs"][0]
        self.assertEqual(x["pairs"]["runtime_validated_pairs"],1)
        self.assertEqual(x["evidence_metrics"]["validated_detection_coverage"],1)
    def test_right_label_wrong_proof(self):
        self.p[0]["evidence_tier"]="code_trace";self.p[0]["trace"]=[{"file":"app.py","line":9}]
        x=assessment(self.t,self.r,self.p,"unused",self.oracle)["runs"][0]
        self.assertEqual(x["metrics"]["confirmed_tp"],1)
        self.assertEqual(x["evidence_metrics"]["validated_positive_confirmations"],0)
        self.assertEqual(x["pairs"]["runtime_validated_pairs"],0)
        self.assertEqual(x["evidence_metrics"]["trace_location_alignment_rate"],1)
    def test_incomplete(self):
        self.r[0]["status"]="failed"
        x=assessment(self.t,self.r,self.p,"unused",self.oracle)["runs"][0]
        self.assertIsNone(x["evidence_metrics"])
    def test_alternate_not_credited(self):
        x=assessment(self.t,self.r,self.p,"unused",lambda *a:{"status":"needs_review","witnessed":None})["runs"][0]
        self.assertEqual(x["evidence_metrics"]["runtime_claim_needs_review"],2)
        self.assertEqual(x["pairs"]["runtime_validated_pairs"],0)
if __name__=="__main__":unittest.main()
