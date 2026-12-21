"""Independent R9 sensitivity and witness reconstruction. No product modules or archive code."""
import collections,difflib,hashlib,json,re,sys
from pathlib import Path
assert __debug__ and sys.flags.isolated and sys.flags.no_site
D=Path(__file__).parent
B=D.parent/'base'
W=B/'worker/review'
def pairs(rows):
    x=dict(rows);assert len(x)==len(rows)
    return x
def read(p):
    return json.loads(p.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda k: 1/0)
def rows(p):
    data=p.read_text()
    i=0
    dec=json.JSONDecoder(object_pairs_hook=pairs)
    while i<len(data):
        if data[i].isspace():
            i+=1
        else:
            x,i=dec.raw_decode(data,i)
            yield x
def sha(data):return hashlib.sha256(data).hexdigest()
def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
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
def mapping(dir):
    return {f.relative_to(dir).as_posix():digest(checked(f)) for f in dir.rglob('*') if f.is_file()}
def filemap(xs):return pairs([(o['path'],o['digest']['hash']) for o in xs])
s=W/'evidence/sensitivity'
gen=s/'inventory/generated'
g=mapping(gen)
assert g==mapping(P/'generated')
summary=readc(s/'summary.json')
assert summary==readc(P/'outside/T03/summary.json')
replay=readc(P/'outside/T03/replay.json')
assert summary['runId']==M['runId']==replay['controllerRun']
assert replay['subject']==dict(id='T03',runId=rid,revision=M['subject'],inputsSha256=A['inputMapSha256'],elfSha256=digest(checked(P/'bin/inventory')))
assert summary['status']=='PASS' and not summary['failures']
assert summary['source']==M['inputsSha256']
assert set(summary['expected'])==summary['results'].keys()==replay['actions'].keys()
target='//app:inventory'
cases={'argument':'step','branch':'decision','clause':'step','contradiction':'arg_r','equality':'arg_r','handler':'applied','induction':'history','refusal':'reject','route':'returns','shared':None,'stutter':'step','witness-link':'examples','write':'step'}
assert set(summary['results'])=={'inventory/'+name for name in cases}|{'inventory/unchanged','echo/unchanged','echo/stateless-write'}
trusted=readc(s/'inventory/unchanged/inputs.json')
runtime=trusted['runtime']
for path,h in runtime.items():assert digest(D.parent/'candidate/clean/runtime'/path)==h
unmodified=s/'inventory/unchanged'
assert readc(unmodified/'candidate.json')==g
orig=readc(unmodified/'result.json')
assert orig['sha256']==digest(checked(unmodified/'link/products/inventory'))==digest(checked(unmodified/'link/products/inventory.verdict'))==digest(checked(P/'bin/inventory'))
assert orig['violation'] is None and orig['status']=='PASS' and orig['wire']['result']=='PASS' and orig['wire']['sha256']==orig['sha256']
assert orig['engine']==digest(checked(unmodified/'link/engine.json')) and orig['audit']==digest(checked(unmodified/'after.report.json'))
assert digest(checked(unmodified/'result.json'))==summary['results']['inventory/unchanged']
out={'run':rid,'unchanged':orig['sha256'],'unchangedInvocation':orig['invocation'],'cases':{}}
inv={orig['invocation']}
files={'main':'app/src/main.rt','spec':'app/specs/Lib.antt','proof':'app/proofs/Lib.antt'}
def named(k):return files[k]
expected={'contradiction':{'main'},'equality':{'main'},'branch':{'main'},'clause':{'main'},'induction':{'spec','proof'},'witness-link':{'proof'},'shared':{'spec'}}
for case,clause in cases.items():
    key='inventory/'+case
    z=s/key
    result=readc(z/'result.json')
    assert result['runId']==M['runId'] and result['project']=='inventory' and result['case']==case and result['status']=='PASS'
    assert digest(z/'result.json')==summary['results'][key]==replay['actions'][key]['digest']
    assert result['invocation'] not in inv
    inv.add(result['invocation'])
    changed=mapping(z/'input')
    assert g.keys()==changed.keys() and changed==readc(z/'candidate.json')
    delta={k for k in g if g[k]!=changed[k]}
    assert delta==set(map(named,expected.get(case,{'main'})))
    record=readc(z/'expectation.json')
    assert set(result['sites'])==set(record['sites'])==delta
    diff=[]
    for path,before,after in record['case']['edits']:
        assert path in delta and before!=after
        old=(gen/path).read_text()
        assert old.count(before)==1
        aftertext=old.replace(before,after)
        assert aftertext==(z/'input'/path).read_text()
        assert result['sites'][path]==old[:old.index(before)].count('\n')+1
        diff.extend(difflib.unified_diff(old.splitlines(keepends=True),aftertext.splitlines(keepends=True),fromfile='approved/'+path,tofile='candidate/'+path))
    assert ''.join(diff)==checked(z/'change.diff').read_text()
    violations=result['violation']
    assert violations and readc(z/'before.report.json')['violation']==violations
    assert result['before']==digest(z/'before.report.json')
    inputs=readc(z/'inputs.json')
    assert result['inputs']==digest(z/'inputs.json') and readc(z/'link/inputs.json')==inputs
    assert inputs=={'app':{k[4:]:v for k,v in changed.items() if k.startswith('app/')},'runtime':runtime}
    assert [a[1:] for a in record['case']['edits'] if a[0]==files['main']]==({
        'contradiction':[['requires arg_r { specs.ValidRequest r }','requires arg_r { specs.ValidRequest r × (r.quantity ≤ 0) }']],
        'equality':[['requires arg_r { specs.ValidRequest r }','requires arg_r { specs.ValidRequest r × (r.id ≡ 1 → r.quantity ≢ s.a) × (r.id ≡ 2 → r.quantity ≢ s.b) }']],
        'clause':[['    ensures balance { specs.Balance s r result }','']],
        'branch':[['Outcome { decision: Reservation::UnknownProduct, next: s }','Outcome { decision: Reservation::InsufficientStock, next: s }']],
        'argument':[['let o = get_inventory(s, id);','let o = get_inventory(s, if id == 1 { 2 } else { 1 });']],
        'handler':[['ProvenKey::At_get_inventory => proven_apply_get_inventory(s, segments, input),','ProvenKey::At_get_inventory => proven_apply_reserve(s, segments, input),']]
    }.get(case,[a[1:] for a in record['case']['edits'] if a[0]==files['main']]))
    if case=='induction':
        assert all(not a[2] for a in record['case']['edits'])
        old={p:b for p,b,_ in record['case']['edits']}
        assert old[files['spec']].startswith('pub history : History\n') and 'preserves s pair.0 pair.1 valid chain.0' in old[files['spec']]
        assert 'initial-returns-clause-history known = specs.history' in old[files['proof']]
    link=z/'link'
    assert not (link/'products').exists() and not (link/'engine.json').exists()
    err=readc(link/'engine.error.json')
    assert err['stage']=='program' and err['exitCode']==1 and err['timeout'] is False
    diag=readc(link/'program/diagnostics.json')
    assert digest(link/'program/diagnostics.json')==result['diagnostics']
    failure=diag['failure']
    assert failure['compilerSha256']==M['compilerSha256'] and failure['target']==target and failure['invocation']['invocationId']==result['invocation']
    assert not failure['bodyFailed'] and failure['sources']=={f'{part}/{k}':v for part,x in inputs.items() for k,v in x.items() if k!='BUILD.bazel'}
    assert all(digest(checked(link/k))==v for k,v in failure['logs'].items())
    assert diag['diagnostics']==readc(link/'observed.json')
    a=list(rows(checked(link/'program/spawns.json')))
    assert not any(x['cacheHit'] or x['mnemonic'] in ('RattlePublish','RattleVerdict') for x in a)
    assert all(x['runner']=='processwrapper-sandbox' for x in a)
    expected_failed={target,target+'.tests'} if failure['validationFailed'] else {target}
    failed=[x for x in a if x['exitCode']]
    assert len(failed)==len(expected_failed) and {x['targetLabel'] for x in failed}==expected_failed
    assert all(x['mnemonic']=='RattleTheorem' and x['exitCode']==1 for x in failed)
    [body]=[x for x in a if x['mnemonic']=='RattleBodies' and x['targetLabel']==target]
    assert body['exitCode']==0
    for row in failed+[body]:
        from_wire=filemap(row['inputs'])
        assert from_wire[row['commandArgs'][0]]==M['compilerSha256']
        for k in delta:
            if row!=body or k.startswith('app/src/'):assert from_wire[k]==changed[k]
    log=checked(link/'program/launch.log').read_text()
    assert failure['transcript'] in log
    if 'validationTranscript' in failure:assert failure['validationTranscript'] in log
    message=diag['diagnostics'][0]
    assert message['phase']=='proof' and message['goals']==result['goals']
    assert message['details'] in log and message['logRef']=='program/launch.log' and 'error: '+message['message'] in log
    if case=='shared':
        assert message['kind']=='rejectedProof' and not message['goals'] and 'G7Instance init' in log
    else:
        [goal]=message['goals']
        assert goal['id'].endswith(clause) and goal['statement'] in log
        if case in ('equality','contradiction'):
            assert goal['id']=='reserve-o-requires-clause-arg_r' and goal['line']==188
            assert ('r.quantity ≤ 0' if case=='contradiction' else 'r.id ≡ 1 → r.quantity ≢ s.a') in goal['statement']
        if case=='induction':assert goal['id']=='returns-clause-history' and 'specs.History' in goal['statement']
        if case=='clause':assert goal['id']=='returns-clause-step' and 'specs.Step' in goal['statement']
        if case=='witness-link':assert sha(goal['statement'].encode())=='e33ff5f9b9e9271ed949d970a0eb66a6b6f8ba8b9a3dd514d623a3ff6127fada'
    out['cases'][case]=dict(edited=result['sites'],binding=violations['kind'],sha256=summary['results'][key],diagnosticSha256=result['diagnostics'],goal=[g['id'] for g in result['goals']],paired=[g['id'] for x in diag['diagnostics'][1:] for g in x['goals']],failureTargets=sorted(expected_failed),logLines=[n for n,x in enumerate(log.splitlines(),1) if x=='error: '+message['message']])
print(json.dumps(out,indent=2,sort_keys=True))
