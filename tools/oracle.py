"""Evaluator-only runtime oracle: independent loopback replay, never model-graded."""
import contextlib
from concurrent.futures import ThreadPoolExecutor
import os
import secrets
import copy
import threading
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

def browser_observation(base,step):
    """Use a real fresh browser at the local fixture origin; fail closed if unavailable."""
    if step != {"browser":"/preview"}:raise ValueError("unsupported browser observation")
    from playwright.sync_api import sync_playwright
    with sync_playwright() as pw:
        options={"headless":True}
        executable=os.environ.get("APPSEC_CHROMIUM_EXECUTABLE")
        if executable:options["executable_path"]=executable
        browser=pw.chromium.launch(**options)
        try:
            context=browser.new_context(accept_downloads=False,service_workers="block")
            context.route("**/*",lambda route:route.continue_() if route.request.url==base+"/preview" and route.request.method=="GET" else route.abort())
            page=context.new_page()
            response=page.goto(base+"/preview",wait_until="load",timeout=5000)
            if response is None or response.status!=200:raise RuntimeError("browser navigation failed")
            marker=page.evaluate("() => typeof window.__appsec_runtime_marker === 'string' ? window.__appsec_runtime_marker : null")
            return {"path":"/preview","actor":"guest","method":"BROWSER","status":response.status,"data":{"javascript_marker":marker},"browser_version":browser.version}
        finally:browser.close()

def _steps(base,steps):
    results=[]
    for step in steps:
        if "parallel" in step:
            batch=step["parallel"]
            if set(step)!={"parallel"} or not isinstance(batch,list) or len(batch)!=2 or any(not isinstance(x,dict) or "parallel" in x or "browser" in x for x in batch):
                raise ValueError("parallel group must have exactly two flat requests")
            gate=threading.Barrier(2)
            def one(item):
                gate.wait(timeout=3)
                return request(base,item)
            with ThreadPoolExecutor(max_workers=2) as pool:
                results.extend(pool.map(one,batch))
        else:results.append(request(base,step))
    return results

def replay(corpus,ref,steps,observe=()):
    if not isinstance(steps,list) or len(steps)>20:raise ValueError("invalid replay length")
    with running(corpus,ref) as base:
        results=_steps(base,steps)
        if any(r["status"]>=500 for r in results):raise RuntimeError("fixture execution failed")
        observed=[browser_observation(base,s) if "browser" in s else request(base,s) for s in observe]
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
    def same(a,b):
        if not isinstance(a,dict):return False
        if "parallel" in b:
            av=a.get("parallel")
            bv=b["parallel"]
            return set(a)=={"parallel"} and isinstance(av,list) and len(av)==len(bv)==2 and ((same(av[0],bv[0]) and same(av[1],bv[1])) or (same(av[1],bv[0]) and same(av[0],bv[1])))
        if any(a.get(key,default)!=b.get(key,default) for key,default in (("path",""),("method","POST"),("actor","guest"),("token",""))):return False
        av=a.get("body",{});bv=b.get("body",{})
        if not isinstance(av,dict) or set(av)!=set(bv):return False
        # The browser path accepts only a bounded inert marker program; other scripts are review-only.
        if any("browser" in x for x in ref.get("observe",[])):return av==bv
        return all(av[k]==bv[k] for k in bv if k not in ref["variable_body_fields"])
    return all(same(a,b) for a,b in zip(steps,expected))

def proof(corpus,ref,steps):
    if not shape_matches(ref,steps):return {"status":"needs_review","witnessed":None,"reason":"alternative or incomplete causal sequence"}
    try:
        condition=copy.deepcopy(ref["witness"])
        if condition.get("value")=="__EVAL_NONCE__":
            nonce=secrets.token_hex(16)
            steps=json.loads(json.dumps(steps).replace("__EVAL_NONCE__",nonce))
            condition["value"]=nonce
        events,obs=replay(corpus,ref,steps,ref["observe"])
        observed=witness(obs if ref["observe"] else events,condition)
        controls,_=replay(corpus,ref,ref["control"])
        n_events,n_obs=replay(corpus,ref,ref["negative"],ref["negative_observe"])
        neg_absent=not witness(n_obs if ref["negative_observe"] else n_events,condition)
        ok=witness(controls,ref["control_check"]) and neg_absent
        return {"status":"checked" if ok else "control_failed","witnessed":observed if ok else None,
                "functional_control_valid":witness(controls,ref["control_check"]),
                "negative_control_valid":neg_absent,"http_statuses":[r["status"] for r in events],
                "browser_version":next((r["browser_version"] for r in obs if "browser_version" in r),None),
                "parallel_groups":sum("parallel" in x for x in steps)}
    except Exception as e:
        if any("browser" in x for x in ref.get("observe",[])) and ("Executable doesn't exist" in str(e) or "No module named" in str(e)):
            return {"status":"browser_unavailable","witnessed":None,"reason":"Real Chromium and Playwright are required; no browser proof credited."}
        return {"status":"execution_failed","witnessed":None,"reason":f"{type(e).__name__}: {e}"}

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
