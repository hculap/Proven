"""Offline reconciliation of the archived evidence. Never import archived code."""
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess as sp
import tarfile
import zipfile

def require(condition, what):
    if not condition:
        raise ValueError(what)

def unique(items):
    result = dict(items)
    require(len(result) == len(items), 'duplicate JSON key')
    return result

def reject_constant(value):
    raise ValueError('invalid JSON numeric literal')

def parse(b):
    return json.loads(b, object_pairs_hook=unique, parse_constant=reject_constant)

def data(path, limit=64 << 20):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size <= limit, path)
    return path.read_bytes()

def read(path):
    return parse(data(path))

def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()

def same(a,b,what):
    # JSON booleans and numbers must not compare as aliases.
    require(encode(a)==encode(b), what)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def identity(obj):
    return digest(encode(obj))

def sha(path):
    require(stat.S_ISREG(path.lstat().st_mode), path)
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def file_ref(root, path):
    return {'file':str(path.relative_to(root)), 'sha256':sha(path)}

def safe_name(name):
    parts = PurePosixPath(name).parts
    require(parts and not name.startswith('/') and '..' not in parts and
            '\\' not in name and '/'.join(parts)==name, 'unsafe name')
    return name

def tree(root):
    files={}
    for p in root.rglob('*'):
        if stat.S_ISDIR(p.lstat().st_mode):
            continue
        files[str(p.relative_to(root))] = sha(p)
    return files

def checksum_list(path):
    entries={}
    for line in data(path).decode().splitlines():
        h,k = line.split('  ',1)
        require(re.fullmatch('[a-f0-9]{64}', h) and k not in entries, path)
        entries[safe_name(k)] = h
    return entries

def git(*args):
    return sp.check_output(['/usr/bin/git', '--no-replace-objects',*args], timeout=30, stdin=sp.DEVNULL)

def blobs(rev):
    require(rev==REV, 'unrequested object')
    listing=git('ls-tree','-rz',rev).split(b'\0')
    require(listing[-1]==b'' and len(listing)<=5000, 'unexpected source tree')
    keys=[]
    for line in listing[:-1]:
        info,name=line.split(b'\t',1)
        mode,kind,oid=info.split()
        require(kind==b'blob' and mode in (b'100644', b'100755'), 'unexpected source kind')
        keys.append((safe_name(name.decode()),oid))
    # Read SHA-1 Git objects from the supplied read-only local graph.
    result={}
    with sp.Popen(['/usr/bin/git','--no-replace-objects','cat-file','--batch'],
                  stdin=sp.PIPE,stdout=sp.PIPE,bufsize=65536) as child:
        for name,oid in keys:
            child.stdin.write(oid+b'\n')
            child.stdin.flush()
            observed,kind,length=child.stdout.readline(120).split()
            size=int(length)
            require(observed==oid and kind==b'blob' and 0<=size<=128<<20, name)
            b=child.stdout.read(size)
            require(len(b)==size and child.stdout.read(1)==b'\n' and
                    hashlib.sha1(b'blob '+length+b'\0'+b).hexdigest().encode()==oid, name)
            result[name]=digest(b)
        child.stdin.close()
        require(child.wait(timeout=10)==0, 'git read')
    require(len(result)==len(keys),'source aliases')
    return result

def one(items):
    only,=items
    return only

from datetime import datetime
import functools
ROOT=Path('/records')
CODE=ROOT/'controller'
REV='32dc8f8bb1a7a155184b6e6156ceb8a2938aa9d5'
RUN=50876099392
LIMITS={'baseline':4,'edited':6,'repair':8}
BIN='bazel-out/k8-fastbuild/bin/'
COMPILER=BIN+'external/rattle+/rattle'
PIN='f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0'
LIB=read(CODE/'toolchain/library.lock.json')
def ordered(obj):
    return digest(json.dumps(obj,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode())

def json_stream(file):
    decoder=json.JSONDecoder(object_pairs_hook=unique,parse_constant=reject_constant)
    raw=data(file).decode()
    pos=0
    while pos<len(raw):
        if raw[pos].isspace():
            pos+=1
            continue
        row,pos=decoder.raw_decode(raw,pos)
        require(type(row) is dict, 'non-object spawn')
        yield row

def slice_map(mapping,prefix):
    return {k[len(prefix):]:v for k,v in mapping.items() if k.startswith(prefix)}

def unique_map(rows,field='id'):
    return unique([(row[field],row) for row in rows])

def digests(rows):
    result={}
    for entry in rows:
        path=entry['path']
        pin=entry['digest']
        require(path not in result and not path.endswith('.verdict.axioms')
                and pin['hashFunctionName']=='SHA-256' and re.fullmatch('[0-9a-f]{64}',pin['hash']),path)
        result[path]=pin['hash']
    return result

def graph(file):
    g=read(file)
    targets=unique_map(g['targets'])
    fragments=unique_map(g['pathFragments'])
    groups=unique_map(g['depSetOfFiles'])
    files=unique_map(g['artifacts'])
    @functools.cache
    def resolve(n):
        node=fragments[n]
        return (resolve(node['parentId'])+'/' if node.get('parentId') else '')+node['label']
    @functools.cache
    def members(n):
        group=groups[n]
        ids=set(group.get('directArtifactIds',[]))
        for child in group.get('transitiveDepSetIds',[]):
            ids.update(members(child))
        return ids
    def pathname(num):
        return resolve(files[num]['pathFragmentId'])
    def pathmap(ids):
        return unique([(pathname(n),files[n].get('isTreeArtifact',False)) for n in ids])
    actions={}
    for a in g['actions']:
        if not a['mnemonic'].startswith('Rattle'): continue
        label=targets[a['targetId']]['label']
        require(not a.get('paramFiles') and a['mnemonic']!='RattleTake', 'unexpected configured action')
        if not label.startswith(('//app:','//runtime:')): continue
        k=pathname(a['primaryOutputId'])
        ii=set().union(*(members(n) for n in a.get('inputDepSetIds',[])))
        require(k not in actions and '--unproved' not in a['arguments'] and '--unproved-module' not in a['arguments'],k)
        actions[k]=(label,a,pathmap(ii),pathmap(a['outputIds']))
    return actions

def match_paths(actual,planned):
    leaves={k for k,d in planned.items() if not d}
    trees={k for k,d in planned.items() if d}
    found=set()
    require(leaves<=actual.keys(), 'missing planned artifact')
    for p in actual.keys()-leaves:
        found.add(one(root for root in trees if p.startswith(root+'/')))
    require(found==trees, 'empty tree')

def fresh_graph(link,pub,broken,source,start,stop):
    prod=BIN+'app/'+pub
    rt=BIN+'runtime/runtime'
    required={base+suffix for base in (rt,prod) for suffix in ('.rtb','.theorem','.tests.theorem')}
    required.update(rt+suffix for suffix in ('.contracts','.typing','.rti'))
    if not broken:
        required.update((prod,prod+'.verdict'))
    plan=graph(link/'program.json')
    observed={}
    outputs={}
    used=set()
    pending=[]
    external={**LIB['library']['proof-products.json'],**LIB['library']['theorems.json'],COMPILER:PIN}
    for row in json_stream(link/'program/spawns.json'):
        primary=one(set(row['listedOutputs'])&required)
        require(primary not in observed, 'duplicate action')
        target,node,imports,exports=plan[primary]
        instant=datetime.fromisoformat(row['metrics']['startTime'])
        failed=row['exitCode']!=0
        require(target==row['targetLabel'] and node['mnemonic']==row['mnemonic'] and
                row['commandArgs']==node['arguments'] and row['cacheHit'] is False
                and row['runner']=='processwrapper-sandbox' and row['exitCode'] in (0,1)
                and row['status']==('NON_ZERO_EXIT' if failed else '')
                and (not failed or (broken and primary in (prod+'.theorem',prod+'.tests.theorem')))
                and start<=instant<=stop and sorted(exports)==sorted(row['listedOutputs']),
                'action alignment '+primary)
        inputs=digests(row['inputs'])
        products=digests(row['actualOutputs'])
        match_paths(inputs,imports)
        match_paths(products,{k:d for k,d in exports.items() if d or not failed})
        if primary!=prod:
            require(inputs[COMPILER]==PIN and row['commandArgs'][0]==COMPILER, 'compiler binding')
        logic=[p for p in LIB['library']['logic.json'] if p in row['commandArgs']]
        if logic:
            base=one(logic)
            for label,prefix in [('logic.json',base+'/'),('logic-sources.json','external/')]:
                values={k:v for k,v in inputs.items() if k.startswith(prefix)}
                require(dict(count=len(values),sha256=digest(json.dumps(values,sort_keys=True,
                        separators=(',',':')).encode()))==LIB['library'][label][base], 'library '+base)
        for k,v in inputs.items():
            if k in source:
                require(v==source[k], 'changed source '+k)
                used.add(k)
            elif k in external:
                require(v==external[k], 'different pinned input '+k)
            elif k.startswith((BIN+'app/',BIN+'runtime/')):
                pending.append((primary,instant,k,v))
            else:
                require(logic and k.startswith(('external/',base+'/')),k)
        for k,v in products.items():
            require(k not in outputs,'output has multiple origins')
            outputs[k]=(instant,v)
        item=dict(target=target,mnemonic=node['mnemonic'],actionKey=node['actionKey'],
                  runner=row['runner'],exitCode=row['exitCode'],inputsSha256=identity(inputs),
                  inputCount=len(inputs),metrics=row['metrics'],output=primary,outputs=products)
        observed[primary]=item
    require(set(observed)==required and used=={k for k in source if not k.endswith('/BUILD.bazel')}
            and observed[prod+'.theorem']['exitCode']==int(broken), 'program execution roster')
    for primary,stamp,k,v in pending:
        require(k in outputs and outputs[k][1]==v and outputs[k][0]<=stamp,'producer '+k)
    if not broken:
        edges={(dst,src) for dst,_,src,_ in pending}
        require({(prod,prod+'.verdict'),(prod+'.verdict',prod+'.theorem'),
                 (prod+'.verdict',prod+'.rtb')}<=edges, 'program linkage')
    return observed

