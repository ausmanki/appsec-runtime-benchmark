"""Create one fresh isolated fixture workspace."""
import argparse,csv,shutil
from pathlib import Path
def prepare_case(corpus,case_id,out):
    root=Path(corpus).resolve();out=Path(out).resolve()
    if out.exists() or out.is_relative_to(root):raise ValueError("output must be new and outside corpus")
    with (root/"scan_scope.csv").open(newline="") as f:
        matches=[r for r in csv.DictReader(f) if r["case_id"]==case_id]
    if len(matches)!=1:raise ValueError("unknown or duplicate case")
    src=(root/matches[0]["source_directory"]).resolve()
    if not src.is_relative_to(root) or not src.is_dir():raise ValueError("invalid case path")
    shutil.copytree(src,out)
    return out
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--dataset",required=True);p.add_argument("--case",required=True);p.add_argument("--out",required=True)
    a=p.parse_args();print(prepare_case(a.dataset,a.case,a.out))
