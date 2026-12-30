import unittest
from score import evaluate

class TestScoring(unittest.TestCase):
    def setUp(self):
        self.truth={c:{"positive":p,"cwe":"CWE-89","category":"sqli","split":"holdout"} for c,p in [("a",True),("b",True),("c",False),("d",False)]}
    def run_record(self,r,i,status="complete"):
        return {"run_id":r,"arm":"A","scope":"holdout","repeat":i,"status":status}
    def prediction(self,r,c,v,det=True):
        return {"run_id":r,"case_id":c,"cwe":"CWE-89","verdict":v,"candidate_detected":det}
    def test_counts_and_uncertainty(self):
        r=evaluate(self.truth,[self.run_record("r",1)],[
            self.prediction("r","a","confirmed"), self.prediction("r","b","insufficient_evidence"),
            self.prediction("r","c","confirmed")])
        m=r["runs"][0]["metrics"]
        self.assertEqual((m["confirmed_tp"],m["confirmed_fp"],m["not_confirmed_positive"]),(1,1,1))
        self.assertEqual(m["candidate_recall"],1)
        self.assertEqual(m["confirmation_recall"],.5)
        self.assertEqual(m["positive_insufficient"],1)
        self.assertEqual(m["negative_no_finding"],1)
    def test_incomplete(self):
        r=evaluate(self.truth,[self.run_record("r",1,"incomplete")],[])
        self.assertIsNone(r["runs"][0]["metrics"])
        self.assertEqual(r["arms"][0]["operational_recall_lower_bound"],0)
        self.assertIsNone(r["arms"][0]["case_flip_rate"])
    def test_flip(self):
        r=evaluate(self.truth,[self.run_record(str(i),i) for i in (1,2,3)],[
            self.prediction("1","a","confirmed"),self.prediction("2","a","ruled_out"),self.prediction("3","a","confirmed")])
        self.assertEqual(r["arms"][0]["flip_cases"],["a"])
        self.assertEqual(r["arms"][0]["case_flip_rate"],.25)
    def test_duplicate_and_cwe(self):
        p=self.prediction("r","a","confirmed")
        for preds in [[p,p],[{**p,"cwe":"CWE-79"}]]:
            with self.assertRaises(ValueError):
                evaluate(self.truth,[self.run_record("r",1)],preds)
if __name__=="__main__":
    unittest.main()
