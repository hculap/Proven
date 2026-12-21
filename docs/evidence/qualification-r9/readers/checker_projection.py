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
lock=read(D.parent/'candidate/clean/toolchain/cycle/acceptance.lock.json')
assert lock['bindingSha256']==R['inputs']['files']['authority/checker/binding.json']
assert lock['programSha256']==R['inputs']['files']['authority/checker/program']
codes={'authorize':1,'display':2,'prove':3,'strict':4,'standalone':1,'b15':2,'native':1,'bridge':2,
       'frozen':1,'approved':2,'proof':1,'structural':2,'insertion':3,'read':1,'execute':2,'body':3,
       'test':5,'approvedDeclaration':6,'proved':1}
class Decode:
    def __init__(self, path):
        raw=checked(path/'stdin').read_bytes()
        assert 0<len(raw)<=16777216 and re.fullmatch(rb'(?:0|[1-9][0-9]*)(?: (?:0|[1-9][0-9]*))*\n',raw)
        self.words=collections.deque(map(int,raw.split()))
        assert all(w<2**64 for w in self.words)
        self.tokens=readc(path/'identities.json')
        assert [x['token'] for x in self.tokens]==list(range(1,1+len(self.tokens)))
        assert len(set((x['kind'], x['value']) for x in self.tokens))==len(self.tokens)
        self.used=set()
        self.size=len(raw)
    def word(self, n):
        assert self.words.popleft()==n
    def val(self,kind,value):
        n=self.words.popleft()
        assert n and self.tokens[n-1]=={'token':n,'kind':kind,'value':value}
        self.used.add(n)
    def fields(self,x,names):
        for spec in names.split():
            key,_,kind=spec.partition('/')
            self.val(kind or key, x[key])
    def scope(self,x):
        self.fields(x,'project profile inputs/input revision run')
    def seal(self,x):
        self.fields(x,'verdict publication verdictBytes/executable publishedBytes/executable elf/executable')
    def bound(self,x):
        self.scope(x['scope'])
        self.seal(x['seal'])
    def trust(self,x):
        self.fields(x,'project profile policy specification permissions roots checker')
        for k in ('scheme','transport','overlay'):self.word(codes[x[k]])
    def node(self,x):
        self.val('item',x['key'])
        self.word(codes[x['role']])
        self.fields(x,'operation formula target/symbol arguments edges/dependencies source effects/effect')
    def world(self,x):
        self.trust(x['trust'])
        self.word(len(x['protected']))
        for row in x['protected']:self.node(row)
        keys=sorted(x['classes'])
        self.word(len(keys)+1)
        self.word(0)
        for i,k in enumerate(keys,1):
            assert self.tokens[i-1]=={'kind':'object','value':k,'token':i}
            a=x['classes'][k]
            self.word(4 if a=='proof' else codes[a] if a else 0)
            self.used.add(i)
        assert not x['extra'] and not x['insertions']
        self.word(0)
        self.word(0)
    def effects(self,x):
        self.word(len(x))
        for eff in x:
            self.val('object',eff['target'])
            self.word(4 if eff['access']=='proof' else codes[eff['access']])
    def common(self,g,p,stage,n,q):
        self.word(1)
        self.word(stage)
        self.word(n)
        self.word(q)
        self.world(g['baseline'])
        self.trust(g['grant'])
        self.scope(g['live'])
        if g['reviewed']:self.scope(g['reviewed'])
        else:
            for _ in range(5):self.word(0)
        for k in ('active','isolated'):assert g[k] is True; self.word(1)
        self.effects(g['rights'])
        self.word(stage)
        self.scope(p['scope'])
        self.word(q)
        self.effects(p['effects'])
        self.world(p['measured'])
    def links(self,x,bound):
        assert x['subjects']['profile']=='b15'
        self.bound(x['subjects']['subjects']['probe'])
        for _ in range(3):self.bound(bound)
        self.val('log',x['transcript'])
        traces=x['traces']
        assert [row['key'] for row in traces]==list(range(1,13))
        self.word(12)
        for row in traces:self.val('log',row['digest'])
    def build(self,x,bound,proof):
        for k in ('before','after'):
            assert x[k]==bound['scope']
            self.scope(x[k])
        for k in ('verdict','published'):
            assert x[k]==bound
            self.bound(x[k])
        assert x['transport']=='native'
        self.word(1)
        obligations=x['obligations']
        assert len(obligations)==len(proof['logs'])
        assert len(set(proof['logs'].values()))==len(proof['logs'])
        self.word(len(obligations))
        for item in obligations:
            self.node(item['node'])
            assert item['bound']==bound
            self.bound(item['bound'])
            assert item['status'] in {'proved','structural'}
            self.word(codes[item['status']])
            for flag in ('full','executed','production'):
                assert item[flag] is True
                self.word(1)
            assert proof['logs'][item['node']['key']]==item['log']
            self.val('log',item['log'])
    def report(self,x,bound,links):
        assert x['live']==bound and x['tested']==elf and x['finalScope']==bound['scope'] and x['transcript']==links['transcript']
        self.bound(x['live'])
        self.val('executable',x['tested'])
        self.val('log',x['transcript'])
        self.scope(x['finalScope'])
        assert len(x['checks'])==12
        self.word(12)
        for check,trace in zip(x['checks'],links['traces'],strict=True):
            i=check['key']
            assert i==trace['key'] and check['parent']==bound and check['log']==trace['digest']
            self.word(i)
            self.bound(check['parent'])
            expected=links['subjects']['subjects']['probe'] if i==8 else bound
            assert check['subject']==expected and check['payload']==expected['seal']['elf']
            self.bound(check['subject'])
            self.val('executable',check['payload'])
            for k in ('passed','full','executed'):
                assert check[k] is True
                self.word(1)
            self.val('log',check['log'])
def canonical(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()
expected={}
for root in (P,P/'tests/counts',P/'tests/pressure'):
    generated={f.relative_to(root).as_posix():digest(checked(f)) for f in (root/'generated').rglob('*') if f.is_file()}
    assert len(generated)==14 and set(generated)=={p for p in R['inputs']['files'] if p.startswith('generated/')}
    h=canonical(R['inputs']['files']|generated)
    if root==P:
        assert h==R['inputs']['sha256']
        expected[elf]=(h,'production')
    else:
        identity=digest(checked(root/'link/products/inventory'))
        assert digest(checked(root/'link/products/inventory.verdict'))==identity
        expected[identity]=(h,root.name)
assert len(expected)==3
records=[]
roles=collections.Counter()

requests=set()
for rel in S['checkerReceipts']:
    assert re.fullmatch('acceptance/[0-9]+/receipt.json',rel)
    path=(P/rel).parent
    receipt=readc(P/rel)
    stage=receipt['stage']
    req=receipt['challenge']['request']
    nonce=receipt['challenge']['nonce']
    assert path.name==str(req) and 0<req<2**64 and 0<nonce<2**64 and req!=nonce and not ({req,nonce}&requests)
    requests.update([req,nonce])
    session=readc(path/'session.json')
    proc=readc(path/'process.json')
    inv=readc(path/'invocation.json')
    final=readc(path/'final.json')
    assert set(k.name for k in path.iterdir())==set(final['files'])|{'final.json','receipt.json'}
    assert final['status']=='consumed' and final['failure'] is None
    assert receipt['invocation']==digest(path/'invocation.json') and receipt['record']==digest(path/'final.json')
    assert session['checker']['binding']==receipt['checker']==lock['bindingSha256'] and session['checker']['elf']==lock['programSha256'] and session['checker']['compiler']==compiler
    assert checked(path/'stderr').stat().st_size==0
    assert checked(path/'stdout').read_bytes()==f'1 {codes[stage]} {nonce} {req} 0\n'.encode()
    assert session['challenge']==final['challenge']==receipt['challenge']
    assert proc['exit']==0 and proc['failure'] is None and proc['signal'] is None
    g, p, trusted, obs=[inv[k] for k in ('authority','proposal','trusted','observed')]
    assert g['stage']==p['stage']==session['stage']==stage
    assert g['action']==p['action'] and g['grant']['checker']==lock['bindingSha256']
    assert g['live']==p['scope'] and g['live']['revision']==M['subject']
    x=Decode(path)
    assert proc['sent']==x.size
    x.common(g,p,codes[stage],nonce,req)
    shape=obs['shape']
    assert shape==trusted['shape']
    x.word({'preflight':0,'artifact':1,'suite':2}[shape])
    if shape!='preflight':
        proof=trusted['proof']
        seal=proof['seal']
        assert seal['elf']==seal['verdictBytes']==seal['publishedBytes']
        wanted,role=expected[seal['elf']]
        if shape=='suite':assert role=='production' and expected[trusted['links']['subjects']['subjects']['probe']['seal']['elf']]==(trusted['links']['subjects']['subjects']['probe']['scope']['inputs'],'counts')
        roles[(shape+'-'+role)]+=1
        assert g['live']=={'project':'inventory','profile':'base','revision':M['subject'],'run':rid,'inputs':wanted}
        bound={'scope':g['live'],'seal':seal}
        x.seal(seal)
        if shape=='suite':
            x.links(trusted['links'],bound)
            assert stage=='strict' and R['checks']['checkerReceipt']==rel
            assert readc(P/'strict'/(str(req)+'.json'))==dict(receipt=rel,links=trusted['links'],observations=obs['report'])
        x.build(obs['build'],bound,proof)
        if shape=='suite':
            x.report(obs['report'],bound,trusted['links'])
    assert not x.words and x.used==set(range(1,1+len(x.tokens)))
    records.append(dict(path=rel,stage=stage,shape=shape,requestBytes=x.size,receiptSha256=digest(path/'receipt.json'),decisionSha256=digest(path/'final.json'),stdinSha256=digest(path/'stdin'),stdoutSha256=digest(path/'stdout')))
assert records[-1]['stage']=='strict' and set((P/'acceptance').glob('*'))=={(P/x['path']).parent for x in records}
assert roles=={'artifact-production':7,'artifact-counts':2,'artifact-pressure':1,'suite-production':1}
print(json.dumps(dict(run=rid,roles=roles,stages=collections.Counter(o['stage'] for o in records),shapes=collections.Counter(o['shape'] for o in records),counts=len(records),checker=lock['programSha256'],binding=lock['bindingSha256'],checks=records),indent=2))
