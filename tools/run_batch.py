"""Run every isolated source fixture using a configurable local analysis command."""
import argparse,csv,json,selectors,subprocess,sys
from pathlib import Path
from prepare_case import prepare_case

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dataset",required=True)
    p.add_argument("--out",required=True);p.add_argument("--serve",action="store_true")
    p.add_argument("--timeout",type=int,default=900);p.add_argument("command",nargs=argparse.REMAINDER)
    a=p.parse_args();command=a.command[1:] if a.command[:1]==["--"] else a.command
    if not command or a.timeout<1:p.error("supply command after -- and positive timeout")
    root=Path(a.dataset).resolve();out=Path(a.out).resolve()
    if out.exists() or out.is_relative_to(root):p.error("out must be a fresh directory outside dataset")
    with (root/"scan_scope.csv").open(newline="") as f:rows=list(csv.DictReader(f))
    ids=[r["case_id"] for r in rows]
    if len(ids)!=len(set(ids)):p.error("duplicate IDs")
    out.mkdir(parents=True);(out/"workspaces").mkdir();(out/"results").mkdir()
    failures=0
    with (out/"status.csv").open("w",newline="") as f:
        w=csv.writer(f);w.writerow(["case_id","status","exit_code"])
        for case in ids:
            proc=None;status="failed";code="";workspace=out/"workspaces"/case
            with (out/"results"/(case+".log")).open("w") as log:
                try:
                    prepare_case(root,case,workspace);url=""
                    if a.serve:
                        proc=subprocess.Popen([sys.executable,"-B","app.py","--port","0"],cwd=workspace,stdout=subprocess.PIPE,stderr=log,text=True)
                        with selectors.DefaultSelector() as sel:
                            sel.register(proc.stdout,selectors.EVENT_READ)
                            if not sel.select(5):raise RuntimeError("server startup timeout")
                            info=json.loads(proc.stdout.readline())
                        if info.get("host")!="127.0.0.1":raise RuntimeError("fixture did not bind loopback")
                        url="http://127.0.0.1:"+str(info["port"])
                    argv=[x.replace("{workspace}",str(workspace)).replace("{url}",url).replace("{case_id}",case) for x in command]
                    res=subprocess.run(argv,cwd=workspace,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,timeout=a.timeout)
                    code=res.returncode;status="success" if code==0 else "analysis_failed"
                except Exception as e:
                    log.write(f"\n{type(e).__name__}: {e}\n");status="execution_failed"
                finally:
                    if proc:
                        proc.terminate()
                        try:proc.communicate(timeout=3)
                        except subprocess.TimeoutExpired:proc.kill();proc.communicate()
            w.writerow([case,status,code]);f.flush();failures+=status!="success"
            print(case,status,flush=True)
    print(f"{len(ids)-failures}/{len(ids)} commands exited successfully. Review logs before certifying completion.")
    if failures:raise SystemExit(1)
if __name__=="__main__":main()
