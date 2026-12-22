"""Independent, pin-specific comparison. Evidence is never imported or executed."""
from collections import Counter
import datetime
import functools
import json
from pathlib import Path
import re
import sys
import uuid

from archive import (DOMAIN, PINS, REV, controller, encode, git, invalid, need, parsed,
                     raw, read, sha, typed, unique)

BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN+"app/admission"
OLD, NEW = BIN+"external/rattle+/rattle", BIN+"trusted/compiler"
ORIGINAL = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
WORKER = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
PROJECTION = "e71a5ef7d3f5da2cb6ab7b86ab58e22af1502fded5eb555ffc74d4d6f7423be7"
VIEWS = ("baseline", "edited", "broken", "repair")
STAGES = ("cold", *VIEWS[1:])
CONFIG = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2"
OVERRIDE = "97577fa3f2fc1c41708ddc18eb945799a6e6511e87b41878aaba85d0e3d826f1"
GRAPHS = {"control":(750,"96d77daaddcb50b5274068636efda6020145aea0b563b8ea8591302f528f9c25"),
          "native":(749,"5ccc449278ec4909278444ee5181dcfd3a45913ae62a29962bc349879fea190e"),
          "domain":(747,"dc6842bd5ee6bfc5ca78d33980f2a85952063766e90c33136432d7350d2d90c6")}
LABEL = "//app:admission"
PUBLISH = ["/bin/bash","-c",'cp "$1" "$2"',"",APP+".verdict",APP]
GLIBC = "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"
THEOREMS = {APP+".theorem",APP+".tests.theorem"}
METHOD = {APP+".rtb":"RattleBodies", APP+".verdict":"RattleVerdict", APP:"RattlePublish",
          **{k:"RattleTheorem" for k in THEOREMS}}
ROOT = "/home/runner/work/Proven/Proven/out/build"
D = "evidence/domain/"
N = "iteration/evidence/"
CONTROL = "--@rattle//bazel:rattle=//trusted:driver"
UPSTREAM = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
ANALYSIS = ["--include_commandline","--include_param_files","--output=jsonproto"]
ENV = {"HOME":"/work/guest/home","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","PATH":"/sdk/bin:/usr/bin:/bin","TZ":"UTC"}


def hashes(data, prefix):
    return {k[len(prefix):]:sha(v) for k,v in data.items() if k.startswith(prefix)}


def check_inputs(c, modes):
    report = parsed(c["admission-sources.json"])
    need(report["run"]==50856660266 and report["revision"]==DOMAIN and report["releaseCredit"] is False
         and set(report["inputs"])==set(VIEWS)-{"broken"}, "origin roster")
    for v,row in report["inputs"].items():
        _,name,_,_,aid,_,_,outer,inner=PINS[v]
        need(row["artifact"]==dict(id=aid, name=name+"-1", digest="sha256:"+outer,
             size_in_bytes=Path("/domain/"+name+".zip").stat().st_size)
             and row["archiveSha256"]==inner and row["inputsSha256"]==typed(hashes(c,"control/sources/"+v+"/")), "origin anchor")
    ticket = parsed(c["ticket-build.json"])
    need(sha(c["ticket-build.json"])=="c58b406bdbb37499f9b6805cb7ef70277e853d03e66dc4d405fc3c0e6efc4c0a"
         and sha(c["control/worker"])==ticket["worker"]==WORKER and modes["control/worker"]==0o555
         and len(c["control/worker"])==111892352 and ticket["releaseCredit"] is False
         and sha(c["ticket-evidence.tar.zst"])==ticket["archives"]["evidence"]
         and ticket["run"]["run"]==50929203742, "ticket acquisition")
    sdk=git("show",REV+":docs/evidence/sdk-r9/descriptor.json")
    request=parsed(c["request.json"])
    need(sha(sdk)=="6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3"
         and request==dict(controller=REV,experiment="admission-origin-01",format="proven.compiler.observations.v1",
                           releaseCredit=False,run="gh-50967785862-1",sdk=parsed(sdk)), "request")
    before=parsed(c["before.json"])
    need(before==parsed(c["after.json"]) and before["compilerSha256"]==ORIGINAL
         and before["sourceRevision"]=="eb28db19e760a4a5729c2cd87b154959b521aa1c"
         and before["sdkLockSha256"]==sha(c["sdk.lock.json"])==request["sdk"]["sdkLockSha256"],"SDK observation")
    control=hashes(c,"control/")
    plan=control.pop("plan.json")
    need(parsed(c["control/plan.json"])==dict(inputs=control, request=sha(encode(request)+b"\n"))
         and parsed(c["guest/invocation.json"])["argv"][-2:]==["cost",plan], "input closure")
    host,proc=parsed(c["result/host.json"]),parsed(c["guest/process.json"])
    need(host["machine"][0]=="Linux" and host["machine"][-1]=="x86_64" and host["clock"]=="CLOCK_MONOTONIC"
         and "avx2" in host["flags"].split() and host["interfaces"]==[[1,"lo"]] and host["tracerPid"]==0
         and proc["exit"]==0 and proc["endNs"]-proc["startNs"]==proc["elapsedNs"]>0
         and all(sha(c["guest/"+k])==proc[k+"Sha256"] for k in ("stdout","stderr")),"guest observation")
    return proc


def predicted(kind, role, folder, ident):
    graph=role=="graph"
    targets=UPSTREAM if role=="upstream" else (["deps("+LABEL+")"] if graph else [LABEL])
    batch=kind=="domain"
    head=["bazel" if batch else "/sdk/bin/bazel", "--nosystem_rc","--nohome_rc"]+(["--batch"] if batch else [])
    args=["aquery" if graph else "build","--define","checked=off","--lockfile_mode=error","--jobs=4"]
    event="--build_event_json_file="+folder+"/events.jsonl"
    log="--execution_log_json_file="+folder+"/spawns.json"
    inv="--invocation_id="+ident
    if batch:
        disk="--disk_cache="+ROOT+"/admission/upstream-cache"
        if graph:
            tail=[disk]+ANALYSIS
        elif role=="upstream":
            tail=[inv,log,event,disk]
        else:
            tail=[disk,inv,log,event]
    else:
        tail=["--spawn_strategy=sandboxed"]
        if kind=="control":
            tail=["--disk_cache=",*tail,CONTROL,inv,event]
        else:
            tail.extend([inv,event,"--disk_cache=/work/cache"])
        if graph:
            tail.extend(ANALYSIS+["--output_file="+folder+"/program.json"])
        else:
            tail.extend(["--noexecution_log_sort",log] if kind=="control" else [log,"--noexecution_log_sort"])
    return head+args+tail+targets,targets


def command(kind, role, folder, data, prefix, key, fail, seen, ident=None):
    cmd=parsed(data[prefix+key])
    domain=kind=="domain"
    cwd=ROOT+"/admission/module" if domain else "/work/module"
    env=dict(ENV,HOME=ROOT+"/admission/home",PATH="/usr/bin:/bin") if domain else ENV
    if domain and role=="graph":
        need(cmd["argv"]==predicted(kind,role,"","")[0] and cmd["environment"]==env and cmd["cwd"]==cwd
             and parsed(data[prefix+"program-graph.exit"])==0,"domain graph launch")
        return None
    if not ident:
        [ident]=[v.split("=",1)[1] for v in cmd["argv"] if v.startswith("--invocation_id=")]
    need(ident not in seen and str(uuid.UUID(ident,version=4))==ident,"invocation")
    seen.add(ident)
    argv,targets=predicted(kind,role,folder,ident)
    need(cmd["argv"]==argv and cmd["environment"]==env and cmd["cwd"]==cwd,"Bazel launch")
    if domain:
        need(parsed(data[prefix+key.removesuffix(".command.json")+".exit"])==0,"domain exit")
    else:
        need(cmd["code" if kind=="native" else "exit"]==int(fail)
             and cmd["elapsedNs"]>0 and 0<=cmd["stopNs"]-cmd["startNs"]-cmd["elapsedNs"]<=(1000 if kind=="native" else 0),"command outcome")
    events=[parsed(line) for line in data[prefix+"events.jsonl"].splitlines()]
    [start]=[x["started"] for x in events if "started" in x]
    [end]=[x["finished"] for x in events if "finished" in x]
    name="aquery" if role=="graph" else "build"
    need(start["uuid"]==ident and start["command"]==name and start["buildToolVersion"]=="9.3.1"
         and start["workingDirectory"]==start["workspaceDirectory"]==cwd and int(start["serverPid"])>1
         and end["exitCode"]==({"name":"BUILD_FAILURE","code":1} if fail else {"name":"SUCCESS"})
         and [i for i,x in enumerate(events) if x.get("lastMessage")]==[len(events)-1],"BEP identity")
    options=argv[argv.index(name)+1:-len(targets)]
    options=["--define checked=off"]+[x for x in options[2:] if x!=CONTROL]
    for label in ("original","canonical"):
        [s]=[x["structuredCommandLine"] for x in events
             if x.get("structuredCommandLine",{}).get("commandLineLabel")==label]
        sections=unique([(z["sectionLabel"],z) for z in s["sections"]])
        opts=[z["combinedForm"] for z in sections["command options"]["optionList"]["option"]]
        suffix=["--client_cwd="+cwd]+options
        if kind=="control" and label=="canonical":
            suffix.append("--@@rattle+//bazel:rattle=//trusted:driver")
        need(sections["command"]["chunkList"]["chunk"]==[name]
             and sections["residual"]["chunkList"]["chunk"]==targets and opts[-len(suffix):]==suffix, "BEP argv")
    return cmd,events,start["serverPid"]


def diagnostics(data):
    lines=data.splitlines()
    need([sha(x) for x in lines if x.startswith(b"error:")]==[
        "6ea5751d2ccc31202409f3f48874a97e368cc0dc6f90f040267a896ec0d43561"]*2
        and lines.count(b" --> app/proofs/Lib.antt:9:41")==2, "wrong error")


def target(kind, events, stderr, app, fail):
    cfg=dict(id=OVERRIDE if kind=="control" else CONFIG)
    [last]=[e for e in events if "completed" in e]
    need(last["id"]=={"targetCompleted":{"label":LABEL,"configuration":cfg}},"unexpected target")
    finished=last["completed"]
    files=[e for e in events if "namedSetOfFiles" in e]
    errors=[e for e in events if "action" in e]
    if fail:
        spawn={"code":"NON_ZERO_EXIT","spawnExitCode":1}
        need(not files and set(finished)=={"failureDetail"} and finished["failureDetail"]["spawn"]==spawn
             and len(errors)==2 and {e["id"]["actionCompleted"]["primaryOutput"] for e in errors}==THEOREMS,
             "failure outcome")
        for item in errors:
            ref=item["id"]["actionCompleted"]
            action=item["action"]
            row=app[ref["primaryOutput"]]
            need(action["type"]==row["mnemonic"]=="RattleTheorem" and action["exitCode"]==row["exitCode"]==1
                 and action["commandLine"]==row["commandArgs"] and action["failureDetail"]["spawn"]==spawn
                 and action["configuration"]==ref["configuration"]==cfg
                 and action["label"]==ref["label"]==row["targetLabel"], "wrong rejection attribution")
        diagnostics(stderr)
        diagnostics("".join(e.get("progress",{}).get("stderr","") for e in events).encode())
    else:
        [file]=files
        [published]=file["namedSetOfFiles"]["files"]
        need(finished=={"success":True,"outputGroup":[{"name":"default","fileSets":[file["id"]["namedSet"]]}]}
             and not errors and "/".join([*published["pathPrefix"],published["name"]])==APP
             and published["uri"].endswith("/execroot/_main/"+APP)
             and (published["digest"],int(published["length"]))==entries(app[APP]["actualOutputs"])[APP],
             "published target")


def graph(kind, data):
    d=parsed(data)
    expected=OVERRIDE if kind=="control" else CONFIG
    need((len(d["actions"]),sha(data))==GRAPHS[kind] and d["configuration"][0]["checksum"]==expected,
         "unexpected raw graph")
    def keyed(collection):
        return unique([(e["id"],e) for e in d[collection]])
    owners=keyed("targets")
    frags,sets=keyed("pathFragments"),keyed("depSetOfFiles")
    @functools.lru_cache(maxsize=None)
    def path(index):
        part=frags[index]
        return (path(part["parentId"])+"/" if "parentId" in part else "")+part["label"]
    art={e["id"]:path(e["pathFragmentId"]) for e in d["artifacts"]}
    trees={art[e["id"]] for e in d["artifacts"] if e.get("isTreeArtifact")}
    @functools.lru_cache(maxsize=None)
    def deps(index):
        row=sets[index]
        return frozenset(art[i] for i in row.get("directArtifactIds",[])).union(
            *(deps(i) for i in row.get("transitiveDepSetIds",[])))
    out={}
    for e in d["actions"]:
        label=owners[e["targetId"]]["label"]
        if not label.startswith("//app:"):
            continue
        need(e["configurationId"]==1 and e.get("executionPlatform","@@platforms//host:host")=="@@platforms//host:host",
             "graph configuration")
        k=art[e["primaryOutputId"]]
        need(k not in out,"duplicate primary output")
        out[k]=(label,e["mnemonic"],e.get("arguments",[]),e.get("environmentVariables",[]),
                sorted(art[i] for i in e["outputIds"]),
                sorted(set().union(*(deps(i) for i in e.get("inputDepSetIds",[])))))
    need(len(out)==27 and set(METHOD)<=out.keys(),"application graph shape")
    path.cache_clear()
    deps.cache_clear()
    return out,trees


def normalize(k):
    return OLD if k==NEW else k


def normalized(table):
    result={}
    for k,(label,method,args,env,outs,ins) in table.items():
        tool=args and args[0]==NEW
        need(NEW not in args[1:] and (NEW in ins)==bool(tool),"executable outside compiler slot")
        result[k]=(label,method,[normalize(args[0]),*args[1:]] if args else [],env,outs,sorted(map(normalize,ins)))
    return result


def entries(files):
    table={}
    for f in files:
        p,d=f["path"],f["digest"]
        need(p not in table and all(k not in ("",".","..") for k in p.split("/"))
             and f["symlinkTargetPath"]=="" and d["hashFunctionName"]=="SHA-256"
             and re.fullmatch("[0-9a-f]{64}",d["hash"]) and re.fullmatch("0|[1-9][0-9]{0,9}",d["sizeBytes"]),
             "file shape or path")
        table[p]=(d["hash"],int(d["sizeBytes"]))
    return table


def rows(body):
    decoded=body.decode("utf8")
    decoder=json.JSONDecoder(object_pairs_hook=unique,parse_constant=invalid)
    pos=0
    while pos<len(decoded):
        if decoded[pos] in " \t\r\n":
            pos+=1
            continue
        r,pos=decoder.raw_decode(decoded,pos)
        yield r


def occupancy(row, key, graph_pair, control, fail, app, known):
    table,trees=graph_pair
    owner,method,args,env,outs,inputs=table[key]
    tool=NEW if control else OLD
    expect=[] if key==APP else [{"name":"GLIBC_TUNABLES","value":GLIBC}]
    need(row["targetLabel"]==owner==LABEL+(".tests" if key==APP+".tests.theorem" else "")
         and row["mnemonic"]==method==METHOD[key] and row["commandArgs"]==args
         and (args==PUBLISH if key==APP else args[0]==tool)
         and row["environmentVariables"]==[dict(name=e["key"],value=e["value"]) for e in env]==expect
         and row["listedOutputs"]==outs, "graph to spawn method")
    expected=set(inputs)-trees
    for name in set(inputs)&trees:
        expected.update(k for k in known if k.startswith(name+"/"))
    actual=entries(row["inputs"])
    need(set(actual)==expected and all(actual[k]==known[k] for k in actual), "action inputs")
    want={p for p in app if p.startswith("src/")} if key==APP+".rtb" else (
         set(app)-{"BUILD.bazel"} if key in THEOREMS else set())
    need({k for k in actual if k.startswith("app/")}=={"app/"+p for p in want},"source scope")
    produced=entries(row["actualOutputs"])
    failed=fail and key in THEOREMS
    need(set(k for k in produced if ".cache/" not in k)==(set() if failed else set(outs)-trees)
         and all(k in outs or k.startswith(key+".cache/") and key+".cache" in outs for k in produced)
         and not (set(produced)&known.keys()), "application output closure")
    need(row["exitCode"]==int(failed) and row["status"]==("NON_ZERO_EXIT" if failed else ""),
         "application status")
    known.update(produced)
    return produced


def compact(d):
    return {k:v[0] for k,v in d.items()}


def windows(row):
    metric=row["metrics"]
    start=round(datetime.datetime.fromisoformat(metric["startTime"]).timestamp()*1000)
    duration=round(float(metric["executionWallTime"].removesuffix("s"))*1000)
    need(duration>=0,"clock")
    return [start,start+duration]


def method(row):
    cmd=list(row["commandArgs"])
    if cmd[0]==NEW:
        cmd[0]=OLD
    elif row["mnemonic"]=="RattleLogic":
        cmd[2]=cmd[2].replace("exec "+NEW+' "$@"',"exec "+OLD+' "$@"')
    need(not any(NEW in arg for arg in cmd),"misplaced compiler substitution")
    return (row["targetLabel"],row["mnemonic"],cmd,row["environmentVariables"],
            sorted((normalize(i["path"]),i["isTool"]) for i in row["inputs"]),
            row["listedOutputs"],sorted(i["path"] for i in row["actualOutputs"]))


def initialize(raw_rows, kind, runtime):
    control=kind=="control"
    compiler=NEW if control else OLD
    source="trusted/observed" if control else "external/rattle+/build/rattle"
    identity=(WORKER,111892352) if control else (ORIGINAL,111869920)
    known,methods,parents={},{},{}
    inputs,upstream={},{}
    for r in raw_rows:
        if r["targetLabel"].startswith("//app:"):
            continue
        key=min(r["listedOutputs"])
        native_cache=not control and r["targetLabel"].startswith("@@rattle+")
        require_runner(r,native_cache)
        need(r["exitCode"]==0 and not r["status"] and key not in methods,"dependency status")
        ins,outs=entries(r["inputs"]),entries(r["actualOutputs"])
        for k,v in ins.items():
            need(inputs.setdefault(k,v)==v,"inconsistent dependency input")
        need(not known.keys()&outs.keys(),"duplicate dependency output")
        known.update(outs)
        if r["targetLabel"].startswith("@@rattle+"):
            upstream.update(outs)
        if key==compiler:
            need(r["mnemonic"]=="Genrule" and r["commandArgs"]==["/bin/bash","-c",
                 "source external/bazel_tools/tools/genrule/genrule-setup.sh; cp "+source+" "+compiler]
                 and ins=={source:identity,"external/bazel_tools/tools/genrule/genrule-setup.sh":(
                    "2138ccc4608e0a41291680587baced12bb80379b6924c3c4c2d9ef272f99139f",866)}
                 and outs=={compiler:identity} and r["listedOutputs"]==[compiler],"different compiler genrule")
        else:
            methods[key]=method(r)
        parents[key]=typed((r["targetLabel"],r["mnemonic"],r["commandArgs"],r["environmentVariables"],
                            sorted((i["path"],i["isTool"]) for i in r["inputs"]),ins,outs))
    need(known[compiler]==identity and len(parents)==(55 if control else 62),"dependency roster")
    external={}
    for k,v in inputs.items():
        if k.startswith("bazel-out/"):
            need(known[k]==v,"generated dependency")
        elif k!=source:
            if k.startswith("runtime/"):
                need(runtime[k[8:]]==v[0],"runtime source")
            else:
                need(k.startswith("external/"),"unknown source")
            known[k]=external[k]=v
    need(len(external)==4436 and len(upstream)==(10976 if control else 10984),"dependency coverage")
    return known,methods,parents,external,upstream


def require_runner(r,hit=False):
    need(r["runner"]==("disk cache hit" if hit else "processwrapper-sandbox") and r["cacheHit"] is hit
         and r["timeoutMillis"]=="0" and r["remotable"] is True and r["cacheable"] is True
         and r["remoteCacheable"] is True,"action execution")


def dependencies(control, native):
    ck,cm,_,ce,cu=control
    nk,nm,_,ne,nu=native
    extras=set(nm)-set(cm)
    need(ce==ne and len(cm)==54 and len(extras)==7 and all(k.endswith(".rto") for k in extras)
         and all(v==nm[k] for k,v in cm.items()), "compiler substitution beyond slot")
    data=raw(Path("/worker-projection.json"))
    need(sha(data)==PROJECTION,"unreviewed crosscheck")
    projection=parsed(data)
    expected=projection["products"]
    need(projection["format"]=="proven.commission-ledger.v1" and projection["releaseCredit"] is False
         and len(expected)==10984 and typed(expected)==projection["productsSha256"]
         and set(nu)==set(expected) and set(expected)-set(cu)==extras|{OLD}
         and all(d==expected[k] for k,d in compact(cu).items()), "worker projection mismatch")
    return {"projectionSha256":PROJECTION,"sharedMethods":len(cm),"externalSources":len(ce)-11,
            "runtimeSources":11,"upstreamMatched":len(cu),"excludedProducts":sorted(extras|{OLD}),
            "sourceInputsSha256":typed(ce),"workerUpstreamSha256":typed(compact(cu)),
            "normalizedMethodsSha256":typed(cm)}


def analyze(raw_rows, kind, view, inputs, initial, graph_pair, events, stderr):
    fail=view=="broken"
    app=unique([(min(x["listedOutputs"]),x) for x in raw_rows if x["targetLabel"].startswith("//app:")])
    need(set(app)==(THEOREMS|{APP+".rtb"} if fail else set(METHOD)),"missing or extra application actions")
    known={**initial,**{"app/"+k:(sha(v),len(v)) for k,v in inputs.items()}}
    produced,methods,consumed={},{},{}
    for k in (APP+".rtb", APP+".theorem",APP+".tests.theorem",APP+".verdict",APP):
        if k not in app:
            continue
        r=app[k]
        require_runner(r)
        produced.update(occupancy(r,k,graph_pair,kind=="control",fail,inputs,known))
        methods[k]=method(r)
        consumed[k]=typed(entries(r["inputs"]))
    need(len(produced)==(311 if fail else 480),"wrong number of products")
    if not fail:
        need(produced[APP]==produced[APP+".verdict"],"publish digest")
    target(kind,events,stderr,app,fail)
    detail={k:{"argvSha256":typed(r["commandArgs"]),"inputsSha256":consumed[k],
               "outputsSha256":typed(entries(r["actualOutputs"])),"inputCount":len(r["inputs"]),
               "outputCount":len(r["actualOutputs"]),"method":r["mnemonic"],"exit":r["exitCode"]}
            for k,r in sorted(app.items())}
    return produced,methods,detail,{k:windows(r) for k,r in app.items()}


def public_products(rows):
    return compact({k:v for k,v in rows.items() if ".cache/" not in k})


def compare(control, native, view):
    c,cm,cd,_=control
    n,nm,nd,_=native
    need(cm==nm and c.keys()==n.keys(), "application method or product roster")
    stable=set() if view=="broken" else {APP,APP+".verdict"}
    need({k for k in c if c[k]==n[k]}=={k for k in c if c[k][0]==n[k][0]}==stable, "changed product set")
    cache={k:v for k,v in c.items() if ".cache/" in k}
    return {"control":cd,"native":nd,"normalizedMethodsSha256":typed(cm),
            "products":public_products(c),"productsSha256":typed(public_products(c)),
            "nativeProducts":public_products(n),"nativeProductsSha256":typed(public_products(n)),
            "treeFiles":len(cache),"allControlSha256":typed(c),"allNativeSha256":typed(n),
            "outputsWithDifferentDigest":len(c)-len(stable),
            "controlCacheSha256":typed(cache),"nativeCacheSha256":typed({k:n[k] for k in cache}),
            "publishedBytes":c[APP][1] if stable else None}


def source_set(data):
    apps={}
    for view in VIEWS:
        base="control/sources/"+("repair" if view=="broken" else view)+"/"
        files={k[len(base):]:v for k,v in data.items() if k.startswith(base)}
        if view=="broken":
            old=b"initial-returns-clause-examples known = specs.witnesses\n"
            new=b"initial-returns-clause-examples known = ?\n"
            need(files["proofs/Lib.antt"].count(old)==1,"refusal source")
            files["proofs/Lib.antt"]=files["proofs/Lib.antt"].replace(old,new)
        need(len(files)==9,"app files")
        apps[view]=files
    return apps


def manifest(files):
    return {k:sha(v) for k,v in files.items()}


def programs(control, proc, apps, runtime, seen):
    need(control["control/experiment.txt"]==b"admission-origin-01\n","experiment")
    measured,checks,clocks={},{},{}
    stop=proc["startNs"]
    servers=set()
    for view,stage in zip(VIEWS,STAGES):
        fail=view=="broken"
        need(manifest(apps[view])==parsed(control["result/"+stage+"-files.json"]),"source snapshot")
        for role in ("graph","program"):
            name=stage+("-graph" if role=="graph" else "")
            p="result/"+name+"/"
            cmd,events,pid=command("control",role,"/result/"+name,control,p,"command.json",fail and role=="program",seen)
            servers.add(pid)
            need(stop<=cmd["startNs"] and cmd["stopNs"]<=proc["endNs"],"control clock order")
            stop=cmd["stopNs"]
            clocks[name]=cmd["elapsedNs"]
            if role=="graph":
                g=graph("control",control[p+"program.json"])
                continue
            batch=list(rows(control[p+"spawns.json"]))
            need(len(batch)==(60 if view=="baseline" else 3 if fail else 5),"control batch size")
            if view=="baseline":
                init=initialize(batch,"control",runtime)
            details=analyze(batch,"control",view,apps[view],init[0],g,events,control[p+"stderr"])
            expected=dict(view=view,releaseCredit=False,products=public_products(details[0]),windows=details[3])
            need(parsed(control[p+"verified.json"])==expected,"incorrect hosted products")
            measured[view]=details
            checks[view]=typed(expected)
            del batch
    need(len(servers)==1 and parsed(control["result/findings.json"])==dict(failed=[],views=checks,releaseCredit=False),
         "control reports or server")
    return measured,init,normalized(g[0]),clocks


def actual_elf(data, root, digest, include_bin):
    want=["build/link/products/admission","build/link/products/admission.verdict","bin/admission"] if include_bin else [
          "products/admission","products/admission.verdict"]
    paths={k[len(root):]:v for k,v in data.items() if k.startswith(root)
           and (k.startswith(root+("build/link/products/" if include_bin else "products/")) or k.startswith(root+"bin/"))}
    if digest is None:
        need(not paths,"rejected output present")
        return
    if include_bin:
        publication=parsed(paths.pop("bin/publication.json"))
        need(publication["name"]=="admission" and publication["directory"]=="build"
             and publication["executable"]=="bin/admission" and publication["identity"]==digest[0]
             and publication["status"]=="PROVED" and re.fullmatch(r"acceptance/[0-9]+/receipt\.json",publication["receipt"])
             and root+publication["receipt"] in data, "publication binding")
    need(set(paths)==set(want) and all(v.startswith(b"\x7fELF") and (sha(v),len(v))==digest
         for v in paths.values()),"original published ELF")


def native(data, apps, runtime, gref, seen):
    review=data[N+"admission-latency-review.json"]
    need(sha(review)=="54f9c7f30324fe7a97d24caebf65f49d3020703510407af3b46a6269a92bdca0","prior reference")
    report=parsed(review)
    need(report["releaseCredit"] is report["signed"] is False and len(report["requests"])==9,"native scope")
    previous,server,stop=None,None,0
    commands=[]
    results={}
    for seq,(inv,digest) in enumerate(report["requests"],1):
        p=N+"native/broker/requests/"+inv+"/"
        role="upstream" if seq==2 else ("graph" if seq==1 or seq%2==0 else "program")
        folder="/work/broker/requests/"+inv
        cmd,events,pid=command("native",role,folder,data,p,"command.json",seq==7,seen,inv)
        sidecars=["events.jsonl","stdout","stderr","program.json" if role=="graph" else "spawns.json"]
        need(cmd["role"]==role and cmd["sequence"]==seq and cmd["previousSha256"]==previous
             and cmd["directory"]==folder and cmd["name"]=="admission" and cmd["invocation"]==inv
             and cmd["server"]["pid"]==int(pid) and (server is None or server==cmd["server"])
             and cmd["startNs"]>=stop and digest==sha(data[p+"command.json"])
             and cmd["files"]=={k:sha(data[p+k]) for k in sidecars},"native request chain")
        previous,server,stop=digest,cmd["server"],cmd["stopNs"]
        commands.append(inv)
        if role=="graph":
            g=graph("native",data[p+"program.json"])
            need(g[0]==gref,"native graph differs")
        elif role=="upstream":
            upstream=list(rows(data[p+"spawns.json"]))
            need(len(upstream)==56,"native upstream")
        else:
            view=VIEWS[(seq-3)//2]
            fail=view=="broken"
            z=parsed(data[N+"result/"+view+"/observed.json"])
            batch=list(rows(data[p+"spawns.json"]))
            need(len(batch)==(11 if seq==3 else 3 if fail else 5),"native spawn roster")
            if seq==3:
                init=initialize(upstream+batch,"native",runtime)
                del upstream
            details=analyze(batch,"native",view,apps[view],init[0],g,events,data[p+"stderr"])
            digest=details[0].get(APP)
            need(z["commands"]==commands and z["runId"]==report["runs"][view]
                 and z["result"]==("REJECTED" if fail else "PROVED")
                 and z["sha256"]==(digest[0] if digest else None) and z["server"]["server_pid"]==int(pid)
                 and parsed(data[N+"result/"+view+".inputs.json"])==dict(app=manifest(apps[view]),runtime=runtime),
                 "native attribution")
            actual_elf(data,"iteration/state/guest/my-api/out/"+z["runId"]+"/",digest,True)
            commands=[]
            results[view]=details
            del batch
    return results,init


def original(view, source, runtime, dependencies, gref, reference, seen):
    d,_=read(view)
    p=D+"link/"
    need(hashes(d,D+"candidate/app/")==manifest(source)
         and parsed(d[p+"inputs.json"])==dict(app=manifest(source),runtime=runtime),"domain origin")
    command("domain","graph","",d,p,"program-graph.command.json",False,seen)
    g=graph("domain",d[p+"program.json"])
    need(g[0]==gref,"domain graph differs")
    for role,stem in (("upstream","upstream"),("program","launch")):
        base=p+role+"/"
        _,events,_=command("domain",role,ROOT+"/"+base[:-1],d,base,stem+".command.json",False,seen)
        if role=="upstream":
            upstream=list(rows(d[base+"spawns.json"]))
    batch=list(rows(d[base+"spawns.json"]))
    need(len(upstream)==56 and len(batch)==11,"domain dependencies")
    init=initialize(upstream+batch,"domain",runtime)
    need(init==dependencies,"domain vs native dependencies")
    details=analyze(batch,"domain",view,source,init[0],g,events,b"")
    need(details[:3]==reference[:3],"domain vs native application outputs or inputs")
    actual_elf(d,p,details[0][APP],False)


def review():
    seen=set()
    c,m=read("control")
    controller(c)
    proc=check_inputs(c,m)
    apps=source_set(c)
    n,_=read("native")
    runtime=parsed(n[N+"result/baseline.inputs.json"])["runtime"]
    control,ci,gref,clocks=programs(c,proc,apps,runtime,seen)
    del c
    prior,ni=native(n,apps,runtime,gref,seen)
    del n
    summary=dependencies(ci,ni)
    result={}
    for v in VIEWS:
        if v!="broken":
            original(v,apps[v],runtime,ni,gref,prior[v],seen)
        result[v]={"inputsSha256":typed(manifest(apps[v])),"domain":v!="broken",**compare(control[v],prior[v],v)}
    need(len(seen)==23,"observed BEP count")
    return {"format":"independent-admission-study.v1","releaseCredit":False,"controller":REV,
            "artifacts":{k:dict(run=v[2],job=v[3],artifact=v[4],zipSha256=v[7],payloadSha256=v[8]) for k,v in PINS.items()},
            "originalSha256":ORIGINAL,"workerSha256":WORKER,
            "graphs":GRAPHS,"normalizedAppGraphSha256":typed(gref),"commandCount":len(seen)+3,
            "controlElapsedNs":clocks,"dependencies":summary,"views":result}
