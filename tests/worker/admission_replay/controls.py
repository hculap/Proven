"""In-memory alterations to real rows, never written back to the archives."""
import copy
from check import (APP, N, analyze, command, encode, graph, initialize,
                   need, parsed, read, rows, source_set)


def controls():
    tested=[]
    c,_=read("control")
    n,_=read("native")
    rt=parsed(n[N+"result/baseline.inputs.json"])["runtime"]
    del n
    views=source_set(c)
    base="result/broken/"
    current=list(rows(c[base+"spawns.json"]))
    p=next(x for x in current if x["listedOutputs"][0]==APP+".theorem")
    cmd,events,_=command("control","program","/result/broken",c,base,"command.json",True,set())
    cold=list(rows(c["result/cold/spawns.json"]))
    data=initialize(cold,"control",rt)[0]
    g=graph("control",c["result/broken-graph/program.json"])

    def replay(batch=current, inputs=views["broken"], log=events, stderr=c[base+"stderr"]):
        return analyze(batch,"control","broken",inputs,data,g,log,stderr)

    def reject(name, reason, test):
        try:
            test()
        except ValueError as exc:
            need(str(exc)==reason,name+" failed at different check")
            tested.append(name)
        else:
            raise ValueError(name+" wrongly admitted")

    def mutate(name, reason, change):
        row=copy.deepcopy(p)
        change(row)
        reject(name,reason,lambda:replay([row if x is p else x for x in current]))

    expected=replay()
    mutate("compiler", "graph to spawn method", lambda x:x["commandArgs"].__setitem__(0,"unmeasured"))
    mutate("argument", "graph to spawn method", lambda x:x["commandArgs"].append("--unproved"))
    mutate("environment", "graph to spawn method", lambda x:x["environmentVariables"].clear())
    mutate("cache-hit", "action execution", lambda x:x.update(cacheHit=True))
    mutate("consumed-digest", "action inputs", lambda x:x["inputs"][0]["digest"].update(hash="0"*64))
    mutate("duplicate-input", "file shape or path", lambda x:x["inputs"].append(x["inputs"][0]))
    mutate("failed-theorem-output", "application output closure",
           lambda x:x["actualOutputs"][0].update(path=APP+".theorem"))
    mutate("false-success", "application status", lambda x:x.update(exitCode=0,status=""))
    reject("different-source","action inputs",lambda:replay(inputs=views["repair"]))
    reject("missing-proof","missing or extra application actions",lambda:replay([x for x in current if x is not p]))
    publish=next(x for x in cold if x["listedOutputs"]==[APP])
    reject("stale-publication","missing or extra application actions",lambda:replay(current+[publish]))
    reject("other-error","wrong error",lambda:replay(stderr=b"error: something else"))
    changed=copy.deepcopy(events)
    next(e["action"] for e in changed if "action" in e)["commandLine"].append("--extra")
    reject("mismatched-BEP","wrong rejection attribution",lambda:replay(log=changed))
    bad=dict(c)
    cmd["argv"][cmd["argv"].index("--jobs=4")]="--jobs=5"
    bad[base+"command.json"]=encode(cmd)
    reject("wrong-launch","Bazel launch",lambda:command(
        "control","program","/result/broken",bad,base,"command.json",True,set()))
    need(replay()==expected,"nonrepeatable")
    return tested
