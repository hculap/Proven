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

import hashlib
def pin(x,sort=True):
    return hashlib.sha256(json.dumps(x,ensure_ascii=False,allow_nan=False,sort_keys=sort,separators=(',',':')).encode()).hexdigest()
def mapping(rows):
    return pairs([(x['path'],x['digest']['hash']) for x in rows])
def streams(p):
    data=checked(p).read_text().strip()
    decoder=json.JSONDecoder(object_pairs_hook=pairs,parse_constant=lambda k: 1/0)
    while data:
        row,n=decoder.raw_decode(data)
        yield row
        data=data[n:].lstrip()
U=P/'tests/unit/link'
unit=readc(U/'engine.json')
base=readc(P/'build/link/engine.json')['program']
b=unit['program']
t=unit['tests']
s=S['tests']['T03']['detail']
assert set(b)==set(base)
assert {k for k in b if b[k]!=base[k]}=={'invocation','logs','actions'}
def strip_metrics(actions):
    return pairs([(x['output'],{k:v for k,v in x.items() if k!='metrics'}) for x in actions])
assert strip_metrics(base['actions'])==strip_metrics(b['actions'])
assert t['programReceiptSha256']==pin(b,False)
assert s['receipt'] in S['checkerReceipts'] and s['receipt'] in S['tests']['T03']['evidence']
assert readc(P/s['receipt'])['stage']=='prove'
assert t['programInvocation']==b['invocation']['invocationId']!=base['invocation']['invocationId']
assert s['testInvocation']==t['invocation'] and s['programInvocation']==b['invocation']
assert s['observations']==t['suites']
assert s['checkedSha256']==b['archivedSha256']==t['programElfSha256']==elf==digest(checked(U/'products/inventory.verdict'))==digest(checked(U/'products/inventory'))
out={'programReceipt':pin(b,False),'tests':{},'actions':{}}
for mode,obj in [('program',b),('tests',t)]:
    assert all(digest(checked(U/f))==h for f,h in obj['logs'].items())
    acts=pairs([(q['output'],q) for q in obj['actions']])
    sizes=collections.Counter()
    for row in streams(U/mode/'spawns.json'):
        assert not row['cacheHit'] and row['exitCode']==0 and row['runner']=='processwrapper-sandbox'
        sizes[row['mnemonic']]+=1
        if row['mnemonic']=='TestRunner':
            assert row['targetLabel'] in t['suites']
            continue
        [key]=[t for t in row['listedOutputs'] if t in acts]
        act=acts.pop(key)
        assert row['targetLabel']==act['target'] and row['mnemonic']==act['mnemonic']
        inputs=mapping(row['inputs'])
        assert pin(inputs)==act['inputsSha256'] and mapping(row['actualOutputs'])==act['outputs']
        assert obj['edges'][key].items()<=inputs.items()
        if row['mnemonic']!='RattlePublish':
            assert inputs[row['commandArgs'][0]]==compiler
        else:
            assert inputs=={key+'.verdict':act['outputs'][key]}
    assert not acts
    out['actions'][mode]=sizes
for label,x in t['suites'].items():
    loc=U/'testlogs'/label[2:].replace(':','/')
    log=checked(loc/'test.log')
    assert digest(log)==x['logSha256'] and digest(checked(loc/'test.xml'))==x['xmlSha256']
    lines=log.read_text().splitlines()
    assert sorted(k.split()[1] for k in lines if k.startswith('ok '))==x['passed']
    assert lines[-1]=='%d passed, 0 failed'%len(x['passed'])
    out['tests'][label]=x['passed']
print(json.dumps(out,indent=2))
