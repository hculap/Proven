"""Offline-only. Produce review candidates, never a trusted enrollment or verdict."""
from pathlib import Path
import stat
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE / "operator"))
import roster as r

PRIOR = "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469"
PRISTINE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
WORKER = "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f"
WRAPPER = "f86d4161005bc11582ac89e5c98e0206e29aaf72f35970cdaf85b8d1af701a16"
OLD = HERE.parent / "pilot.json"


def preflight(root):
    r.require(root.is_absolute() and root.resolve(strict=True)==root)
    paths = {}
    for phase in r.PHASES:
        files = [phase+"/spawns.json",phase+"-graph/program.json",phase+"-files.json"]
        if phase in ("cold","changed"):
            files.append(phase+"-transit.json")
        for path in files:
            source=root/path
            meta=source.lstat()
            r.require(source.resolve(strict=True)==source and stat.S_ISREG(meta.st_mode)
                      and meta.st_nlink==1 and 0<meta.st_size<=128<<20,path)
            paths[path]=r.sha(source.read_bytes())
    return paths


def aliases(rows):
    by_name={}
    for row in rows:
        key=row["command"]
        r.require(key not in by_name,"duplicate command")
        by_name[key]=row
    return by_name


def compare(prior, table):
    """Compare every new action against the prior measured graph, then bind its dataflow."""
    r.require(table["format"]=="proven.rattle-ticket.v2" and table["compiler"]==WORKER)
    r.require(prior["compiler"]==PRISTINE and prior["format"]=="proven.rattle-action.v1")
    r.require(table["graph"]==prior["graph"]==r.GRAPH and table["commands"]==prior["commands"])
    r.require(set(table["views"])==set(r.PHASES))
    upstream={}
    changes={}
    success=None
    for phase in r.PHASES:
        r.require(table["views"][phase]["app"]==prior["views"][phase]["app"],phase+" source")
        before=aliases(r.expand(prior,phase))
        now=aliases(r.expand(table,phase))
        r.require(set(before)==set(now),phase+" command set")
        produced={}
        changed=[]
        for key,row in now.items():
            ref=before[key]
            for field in row:
                if field in ("inputs","outputs"):
                    r.require(set(row[field])==set(ref[field]),phase+" "+field+" for "+key)
                else:
                    r.require(r.encode(row[field])==r.encode(ref[field]),phase+" "+field)
            for path, pair in row["outputs"].items():
                r.require(path.startswith(r.BIN) and path not in produced and path not in upstream,path)
                if pair!=ref["outputs"][path]:
                    # Only projected compiler products can vary. Publication,
                    # verdict ELF, source material and shell products remain exact.
                    r.require(row["action"] and path not in (r.APP+"hello.verdict",r.APP+"hello"),path)
                    changed.append(path)
                produced[path]=pair
        for key,row in now.items():
            for path, pair in row["inputs"].items():
                if path.startswith(r.BIN):
                    r.require(pair==produced.get(path,upstream.get(path)),phase+" stale "+path)
                else:
                    r.require(pair==before[key]["inputs"][path],phase+" input "+path)
        if phase=="cold":
            upstream={k:v for k,v in produced.items() if not k.startswith(r.APP)}
        if phase=="broken":
            r.require(all(r.APP+"hello"+x not in produced for x in ("",".theorem",".tests.theorem",".verdict")))
        else:
            r.require(produced[r.APP+"hello"]==produced[r.APP+"hello.verdict"])
            application={k:v for k,v in produced.items() if k.startswith(r.APP) and ".cache/" not in k}
            if phase=="changed":
                success=application
            if phase in ("repair","control"):
                r.require(application==success,phase+" differs from successful edit")
        changes[phase]=sorted(changed)
    return changes


def pins(table):
    result={}
    for phase in r.PHASES:
        result[phase]={}
        for row in r.expand(table,phase):
            if not row["action"]:
                continue
            scope=r.scope(row)
            key=scope["argvSha256"]
            words=r.args({"targetLabel":row["label"], "commandArgs":table["commands"][row["command"]],
                "mnemonic":row["mnemonic"]})
            r.require(key not in result[phase] and key==r.sha(r.encode(words)))
            prefix=scope["primary"]+".cache/"
            cache={k.removeprefix(prefix):v for k,v in scope["outputs"].items()
                   if k.startswith(prefix) and scope["role"]}
            result[phase][key]=[r.sha(r.encode(scope)),r.sha(r.encode(cache))]
    return r.encode(result)


def candidates(root):
    r.require((r.COMPILER,r.RELAY)==(WORKER,WRAPPER))
    raw=OLD.read_bytes()
    r.require(r.sha(raw)==PRIOR)
    prior=r.parse(raw)
    before=preflight(root)
    table=r.make(root)
    changes=compare(prior,table)
    # A directly relabelled pristine cohort must never enroll.
    for phase in r.PHASES:
        r.require(r.APP+"hello.rtb" in changes[phase],"unchanged compiler header "+phase)
    r.require(before==preflight(root),"changed raw evidence")
    output=r.encode(table)
    return {"pilot.json":output,"action/src/pins.json":pins(table),
            "action/src/roster.sha256":r.sha(output).encode(),
            "action/src/worker.pin":WORKER.encode(),
            "delta.json":r.encode(changes),"sources.json":r.encode(before)}


if __name__=="__main__":
    r.require(len(sys.argv)==3,"usage: derive.py RAW_RESULT NEW_REVIEW_DIR")
    output=candidates(Path(sys.argv[1]).absolute())
    destination=Path(sys.argv[2]).absolute()
    r.require(destination.parent.resolve(strict=True)==destination.parent)
    destination.mkdir(mode=0o700)
    for name,data in output.items():
        path=destination/name
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with path.open("xb") as item:
            item.write(data)
        print(r.sha(data), name, len(data))
    print("Review delta.json and raw evidence independently before binding operator/actions.py ROSTER.")
