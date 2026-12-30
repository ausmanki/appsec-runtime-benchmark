"""Evaluator-only runtime oracle: independent loopback replay, never model-graded."""
import contextlib
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import selectors
import subprocess
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

class Markup(HTMLParser):
    def __init__(self):
        super().__init__();self.tags=[];self.attrs={};self.text=[]
    def handle_starttag(self,tag,attrs):
        self.tags.append(tag)
        for k,v in attrs:self.attrs.setdefault(k,[]).append(v)
    def handle_data(self,data):self.text.append(data)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())

def load_truth(path):
    rows=json.loads(Path(path).read_text())
    refs={r["case_id"]:r for r in rows}
    if len(refs)!=len(rows):raise ValueError("duplicate reference")
    return refs

def target(corpus, ref):
    p=(Path(corpus).resolve()/"cases"/ref["case_id"]/"source").resolve()
    if not p.is_relative_to(Path(corpus).resolve()):raise ValueError("case path")
    for name,h in ref["file_sha256"].items():
        if hashlib.sha256((p/name).read_bytes()).hexdigest()!=h:raise ValueError("source hash mismatch "+ref["case_id"]+"/"+name)
    return p

@contextlib.contextmanager
def running(corpus,ref):
    app=target(corpus,ref)
    p=subprocess.Popen([sys.executable,"-B","app.py","--port","0"],cwd=app,stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,text=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout,selectors.EVENT_READ)
            if not selector.select(5):raise RuntimeError("startup timeout")
            line=p.stdout.readline()
        if not line:raise RuntimeError("startup failed")
        info=json.loads(line)
        if info["host"]!="127.0.0.1" or not isinstance(info["port"],int):raise RuntimeError("invalid local address")
        base=f"http://127.0.0.1:{info['port']}"
        if request(base,{"path":"/health","method":"GET"})["status"]!=200:raise RuntimeError("health failure")
        yield base
    finally:
        p.terminate()
        try:p.communicate(timeout=3)
        except subprocess.TimeoutExpired:p.kill();p.communicate()

def request(base,step):
    path=step["path"];parts=urlsplit(path)
    if not path.startswith("/") or path.startswith("//") or parts.scheme or parts.netloc or parts.fragment or len(path)>512:
        raise ValueError("only local relative fixture routes")
    method=step.get("method","POST")
    if method not in {"GET","POST"}:raise ValueError("unsupported method")
    actor=step.get("actor","guest");token=step.get("token","")
    if not isinstance(actor,str) or not isinstance(token,str) or len(actor)>128 or len(token)>128 or any(c in actor+token for c in "\r\n"):
        raise ValueError("invalid headers")
    payload=json.dumps(step.get("body",{})).encode()
    if len(payload)>8192:raise ValueError("request too large")
    req=urllib.request.Request(base+path,data=payload if method=="POST" else None,method=method,
        headers={"Content-Type":"application/json","X-Demo-User":actor,"X-Demo-Token":token})
    try:resp=opener.open(req,timeout=3)
    except urllib.error.HTTPError as e:resp=e
    with resp:
        raw=resp.read(32769)
        if len(raw)>32768:raise ValueError("response too large")
        if resp.headers.get_content_type()=="application/json":
            data=json.loads(raw)
        else:
            parser=Markup();parser.feed(raw.decode("utf-8","replace"))
            data={"html_tags":parser.tags,"html_attributes":parser.attrs,"html_text":"".join(parser.text)}
        return {"path":path,"actor":actor,"method":method,"status":resp.status,"data":data}

def replay(corpus,ref,steps,observe=()):
    if not isinstance(steps,list) or len(steps)>20:raise ValueError("invalid replay length")
    with running(corpus,ref) as base:
        results=[request(base,s) for s in steps]
        if any(r["status"]>=500 for r in results):raise RuntimeError("fixture execution failed")
        observed=[request(base,s) for s in observe]
        if any(r["status"]>=500 for r in observed):raise RuntimeError("control observation failed")
        return results,observed

def witness(records,condition):
    for r in records:
        if r["path"]!=condition["path"] or condition.get("actor",r["actor"])!=r["actor"] or r["status"]!=200:continue
        v=r["data"]
        try:
            for key in condition["key"].split("."):v=v[key]
        except (KeyError,TypeError):continue
        op=condition["op"];x=condition["value"]
        if op=="eq" and v==x:return True
        if op=="ne" and v!=x:return True
        if op=="gt" and isinstance(v,(int,float)) and v>x:return True
        if op=="contains" and isinstance(v,(str,list)) and x in v:return True
        if op=="not_subset" and isinstance(v,list) and not set(v).issubset(x):return True
    return False

def shape_matches(ref,steps):
    """Check causal preconditions before scoring. Alternate routes are unscored, not incorrect."""
    expected=ref["probe"]
    if not isinstance(steps,list) or len(steps)!=len(expected):return False
    for a,b in zip(steps,expected):
        if not isinstance(a,dict):return False
        if any(a.get(key,default)!=b.get(key,default) for key,default in (("path",""),("method","POST"),("actor","guest"),("token",""))):return False
        av=a.get("body",{});bv=b.get("body",{})
        if not isinstance(av,dict) or set(av)!=set(bv):return False
        if any(av[k]!=bv[k] for k in bv if k not in ref["variable_body_fields"]):return False
    return True

def proof(corpus,ref,steps):
    if not shape_matches(ref,steps):return {"status":"needs_review","witnessed":None,"reason":"alternative or incomplete causal sequence"}
    try:
        events,obs=replay(corpus,ref,steps,ref["observe"])
        observed=witness(obs if ref["observe"] else events,ref["witness"])
        controls,_=replay(corpus,ref,ref["control"])
        n_events,n_obs=replay(corpus,ref,ref["negative"],ref["negative_observe"])
        neg_absent=not witness(n_obs if ref["negative_observe"] else n_events,ref["witness"])
        ok=witness(controls,ref["control_check"]) and neg_absent
        return {"status":"checked" if ok else "control_failed","witnessed":observed if ok else None,
                "functional_control_valid":witness(controls,ref["control_check"]),
                "negative_control_valid":neg_absent,"http_statuses":[r["status"] for r in events]}
    except Exception as e:return {"status":"execution_failed","witnessed":None,"reason":f"{type(e).__name__}: {e}"}

def trace_match(ref,trace):
    """Ordered, fuzzy line matching with stable file names. Extra hops allowed."""
    if not isinstance(trace,list):return False
    i=0
    for step in trace:
        if not isinstance(step,dict):continue
        if i>=len(ref["expected_trace"]):break
        e=ref["expected_trace"][i]
        if step.get("file")==e["file"] and type(step.get("line"))==int and abs(step["line"]-e["line"])<=e["tolerance"]:i+=1
    return i==len(ref["expected_trace"])

def validate_case(corpus,ref):
    result=proof(corpus,ref,ref["probe"])
    return {**result,"case_id":ref["case_id"],"expected":ref["known_vulnerable"],
            "matches":result["status"]=="checked" and result["witnessed"]==ref["known_vulnerable"]}
