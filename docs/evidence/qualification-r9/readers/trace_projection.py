"""Supplementary read-only reconstruction of every original R9 PR checker frame."""
import collections, hashlib, json, re, sys
from pathlib import Path
assert __debug__ and sys.flags.isolated and sys.flags.no_site
D=Path(__file__).parent
B=D.parent/'base'
W=B/'worker/review'
def pairs(rows):
    x=dict(rows)
    assert len(x)==len(rows)
    return x
def read(p):
    return json.loads(p.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda k: 1/0)
def digest(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
M=read(B/'measurement.json')
assert digest(B/'measurement.json')==sys.argv[1]
assert digest(B/'qualified/prerequisites/subject.json')==sys.argv[2]
assert digest(W/'checksums.txt')==M['checksumsSha256']
F=pairs([(p,h) for h,p in [s.split('  ',1) for s in (W/'checksums.txt').read_text().splitlines()]])
A=read(D/'q9/coverage.json')
rid=A['runId']
assert re.fullmatch(r'p-[a-f0-9]{32}',rid)
assert A['measurement']==M
P=W/'evidence/cli/work/project/out'/rid
def checked(path):
    assert path.resolve()==path and path.is_file() and path.stat().st_nlink==1
    assert digest(path)==F[path.relative_to(W).as_posix()]
    return path
def readc(p):return read(checked(p))
R=readc(P/'report.json')
S=readc(P/'state.json')
assert R['run']['runId']==rid and S['runId']==rid and R['run']['scope']=='PR'
assert R['run']['commit']==M['subject']=='eb28db19e760a4a5729c2cd87b154959b521aa1c'
compiler=M['compilerSha256']
elf=digest(checked(P/'bin/inventory'))

import base64
summary=read(D/'q9/corpus.json')
result={}
for n in range(4,10):
    suite='T%02d'%n
    observe=P/'tests/independent/observations'/suite
    journal=checked(observe/'events.jsonl')
    assert digest(journal)==summary['samples'][suite]['eventsSha256']
    active={}
    files={journal.name}
    counts=collections.Counter()
    roles=collections.Counter()
    proc=collections.Counter()
    for line in journal.read_bytes().splitlines():
        x=json.loads(line,object_pairs_hook=pairs,parse_constant=lambda k: 1/0)
        pid=x.get('pid')
        kind=x['event']
        if kind=='launch':
            proc['launch']+=1
            assert pid not in active
            z=x['role']
            assert z==('instrumented' if n==8 else 'pressure' if z=='pressure' and n==7 else 'production')
            roles[z]+=1
            h=elf if z=='production' else digest(checked(P/('tests/pressure' if z=='pressure' else 'tests/counts')/'link/products/inventory'))
            assert x['sha256']==h
            for ext in ('stdout','stderr'):
                name=x[ext]
                assert name=='server-%04d.%s'%(proc['launch'],ext) and name not in files
                files.add(name)
            assert checked(observe/x['stdout']).read_bytes()==b'127.0.0.1:8080\n'
            active[pid]={'captured':checked(observe/x['stderr']).read_bytes(),'events':[],'predictions':[],'role':z,'hash':h,'seen':False}
        if kind=='live-identity':
            assert x['sha256']==active[pid]['hash'] and x['role']==active[pid]['role']
            active[pid]['seen']=True
        if kind=='stderr-line':
            active[pid]['events'].append(base64.b64decode(x['lineBase64'],validate=True))
        if n==8 and kind=='exchange':
            assert x['expected']['trace']==x['observedTrace']
            active[pid]['predictions'].append((x['observedTrace']+'\n').encode())
        if n==8 and kind=='interrupted':
            # tests/wire/suites.py:111-127 consumes the no-call trace before recovery and only then appends interrupted.
            recovery=active[pid]['predictions'][-3:]
            assert recovery==[b'PROVEN_TRACE health 0 0 0\n',b'PROVEN_TRACE get_inventory 0 1 0\n',b'PROVEN_TRACE get_inventory 0 1 0\n']
            assert x['case'] in {'trace-eof-headers','trace-eof-body','trace-timeout'}
            active[pid]['predictions'].insert(-3,b'PROVEN_TRACE - 0 0 0\n')
        if n==8 and kind=='reset-incomplete':
            assert x['observedTrace']=='PROVEN_TRACE - 0 0 0'
            active[pid]['predictions'].append(b'PROVEN_TRACE - 0 0 0\n')
        if kind=='pressure':
            active[pid]['predictions'].append(('PROVEN_PRESSURE %s %s %s timeout\n'%(x['sent'],x['total'],x['observedShortWrites'])).encode())
        if kind=='stop':
            state=active.pop(pid)
            assert state['seen'] and state['events']==state['predictions'],(suite,pid,state['seen'],len(state['events']),len(state['predictions']),state['events'][:8],state['predictions'][:8])
            assert b''.join(state['events'])==state['captured']
            if state['role']=='production': assert state['captured']==b''
            counts.update(y.decode().rstrip('\n') for y in state['events'])
            proc['stop']+=1
    assert not active and proc['launch']==proc['stop']==summary['samples'][suite]['sessions']
    if n==6: assert checked(observe/'openapi.http.json').read_bytes()==checked(P/'openapi.json').read_bytes()
    assert files|({'openapi.http.json'} if n==6 else set())==set(p.name for p in observe.iterdir())
    result[suite]={'sessions':roles,'streams':len(files)-1,'lines':counts}
print(json.dumps(result,indent=2))
