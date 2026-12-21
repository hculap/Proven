"""Independent acquisition and source comparison for one bounded rehearsal."""
from common import *

FILES={
'baseline':(157035280896,17470873716,'7afcb00b058d5c15c074e14ce4825adccb346561dbfa2151a3b2b6029328eb4e','e6223d8ec20d9fc6262a20f3e18b053244ab904c1fa1928dcc2d794150198d8c'),
'edited':(157035281550,17472436932,'923009c49bc61e46b3e4cc70e1e41e8a418971f2ff45200cb34446a97123906c','9fc92121d4d699e14756eef82c96b0b592f8f3088ce8db42b63d9abe4fd758b3'),
'repair':(157035281643,17470379435,'372b778fdd8fa041b86d5fbe44b88d152cc51bf0e938e86e83c225be1114459b','99820b156d69e76d12b3361dcadb4d371cde70673751208f9e97226949955407')}
HOST=Path('/home/runner/work/Proven/Proven')
WORK=HOST/'out/build'
POLICY='docs/evidence/iteration-domain/evidence.json'
MAP_PIN='c2b0510d201776c5d9fac3c3be78d8b1521acf901139b09a38639f1fe481c9dc'
INTENT='docs/reviews/iteration-intent.md'
MAP=read(CODE/POLICY)
BAZEL='7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c'
HOSTED=f'gh-{RUN}-1'
ADAPTER='3a37fcf0c841d24d13210c11c1397edf06f0ea0826bb057794268b0831ef0178'
UPSTREAM='3237c1496bb7566637d2bacf51c67d8c984d4e56'
OBS='tests/iteration-rejection/'

def evidence(v):
    require(v in LIMITS,'unrecognized view')
    return ROOT/('iteration-domain-'+v)/'evidence'

REGISTRATION='5b97b64d3176fe1eb0b7ac0e8ee42f6f757f9f4d'
CONTROLS='8ca2725ce9e477f25610b033e608939c4b1257b2'
PRIOR='22865b93cfcd8581a2d5f2508bd8713dd71df8f7'
PARENT='5d4b84a205182653088402f223ffd63d4fadcc82'

def compare_sources():
    def changes(previous,*paths):
        git('merge-base','--is-ancestor',previous,REV)
        rows=git('diff','--no-ext-diff','--no-textconv','--name-only','-z',previous,REV,'--',*paths)
        return sorted([safe_name(k.decode()) for k in rows.split(b'\0') if k])
    protected=['tests/iteration-domain','runtime','framework','tools/proven/src/generation',
       'tools/proven/src/engine/tests.rs','tools/proven/src/engine/tests/sensitivity.rs',
       'toolchain/compiler.lock.json','toolchain/library.lock.json','toolchain/cli/inputs',
       'toolchain/pins.env','docs/reviews/iteration-intent.md']
    require(MAP['registration']==REGISTRATION and not changes(REGISTRATION,*protected),'authorization drift')
    exception=[OBS+'observe.py',OBS+'test_observe.py']
    require(changes(CONTROLS,'tests/iteration-rejection','toolchain/iteration/rejection',
                 '.github/workflows/iteration-domain.yml')==exception,'changed rejection controls')
    diff=sorted(exception+['toolchain/iteration/domain.txt'])
    require(changes(PARENT)==diff and git('rev-parse',REV+'^').decode().strip()==PARENT and
       [k for k in changes(PRIOR) if not k.startswith('docs/')]==diff,'unexpected controller or engine changes')
    require(all(git('ls-tree','-r',REGISTRATION,'--',p) for p in protected),'unmapped historical input')
    return dict(registered=REGISTRATION,unchangedFromRegistration=protected,negativePlan=CONTROLS,
        precedingController=PRIOR,parent=PARENT,changedFromParent=diff)

def sources():
    original=blobs(REV)
    require(original==tree(CODE),'controller source closure')
    lock=read(CODE/'toolchain/compiler.lock.json')
    require(sha(CODE/POLICY)==MAP_PIN and MAP['intent']['sha256']==sha(CODE/INTENT)
            and MAP['run']==50856660266 and MAP['attempt']==1
            and lock['upstream']==UPSTREAM and lock['compilerSha256']==LIB['compilerSha256']==PIN
            and MAP['shared']['compilerSha256']==PIN
            and MAP['shared']['compilerLockSha256']==original['toolchain/compiler.lock.json']
            and MAP['shared']['libraryLockSha256']==original['toolchain/library.lock.json']
            and original['toolchain/pins.env']=='d13480fe809dae0e03feaf6a62094ca11f2d8b3dc257d8d51821641c3bce91b7'
            and all(original['runtime/'+k]==v for k,v in MAP['shared']['runtimeInputs'].items()),'trust input')
    api=read(ROOT/'run.json')
    require(api['repository']['id']==1503483368 and api['repository']['full_name']=='hculap/Proven'
            and api['actor']['login']==api['triggering_actor']['login']=='hculap'
            and api['head_sha']==REV and api['id']==RUN and api['run_attempt']==1
            and api['path']=='.github/workflows/iteration-domain.yml' and api['event']=='push'
            and api['head_branch']=='feat/proven-native' and api['status']=='completed'
            and api['conclusion']=='success','Actions run')
    for v in LIMITS:
        e=evidence(v)
        require(checksum_list(e/'proven.sha256')==original and not data(e/'controller-status.log')
                and data(e/'runner.txt').decode().splitlines()==[REV,str(RUN),'1','ubuntu24','20261129.29.1']
                and data(e/'run-id').decode().strip()==HOSTED and data(e/'variant.txt').decode().strip()==v,
                'source ledger '+v)
        require(all(sha(e/k)==original['toolchain/'+k] for k in ('compiler.lock.json','library.lock.json','pins.env'))
            and checksum_list(e/'inspect.sha256')['engine-tests']==ADAPTER and
            checksum_list(e/'bazel.sha256')=={f'home/.cache/bazelisk/downloads/sha256/{BAZEL}/bin/bazel':BAZEL},
            'toolchain identity '+v)
        report=read(e/'permissions.json')
        host=data(e/'guest.host').decode()
        require(report['network']==[[1,'lo']] and 'x86_64' in report['platform']
               and report['clock']['monotonic'] is True and not report['clock']['adjustable']
               and ' avx2 ' in host and ' bmi2 ' in host and 'Linux ' in host,'machine summary '+v)
        for log in ('domain.log','rejection.log'):
            text=data(e/log)
            if log=='domain.log':
                require(all(s in text for s in (b'upstream/rattle/build/rattle: OK',b'engine-tests: OK',b'home/bin/bazel: OK')),
                        'guest tool verification')
    selected=[INTENT,POLICY,'.github/workflows/iteration-domain.yml','toolchain/compiler.lock.json',
        'toolchain/library.lock.json','toolchain/iteration/domain-work.sh','toolchain/iteration/rejection/work.sh',
        'tools/proven/src/engine/tests.rs','tools/proven/src/engine/tests/sensitivity.rs',
        OBS+'claims.py', OBS+'records.py', OBS+'observe.py']
    return dict(comparison=compare_sources(),revision=REV,files=len(original),ledgerSha256=sha(evidence('baseline')/'proven.sha256'),
         pins={f:original[f] for f in selected},compilerSha256=PIN,bazelSha256=BAZEL,adapterReportedSha256=ADAPTER,
         api={k:sha(ROOT/k) for k in ('run.json','jobs.json','artifacts.json')})

def archive(view):
    job_id,art_id,pin,manifest=FILES[view]
    jobdata=read(ROOT/'jobs.json')
    assets=read(ROOT/'artifacts.json')
    tag='iteration-domain-'+view
    job=one(x for x in jobdata['jobs'] if x['name']==f'domain ({view})')
    art=one(x for x in assets['artifacts'] if x['name']==tag+'-1')
    require(jobdata['total_count']==len(jobdata['jobs'])==assets['total_count']==len(assets['artifacts'])==3
            and job['conclusion']=='success' and job['status']=='completed'
            and job['head_sha']==REV and job['id']==job_id and job['run_id']==RUN and job['run_attempt']==1
            and art['id']==art_id and not art['expired'] and art['digest']=='sha256:'+pin
            and art['workflow_run']==dict(id=RUN,repository_id=1503483368,head_repository_id=1503483368,
                  head_branch='feat/proven-native',head_sha=REV),'job or asset '+view)
    log=ROOT/(str(job_id)+'.log')
    note=data(log).decode()
    require('SHA256 digest of uploaded artifact is '+pin in note and
            f'Artifact {tag}-1 successfully finalized. Artifact ID {art_id}' in note
            and 'Image: ubuntu-24.04' in note and 'Version: 20261129.29.1' in note
            and '##[error]' not in note,'job log '+view)
    z=ROOT/(tag+'.zip')
    t=ROOT/(tag+'.tar.zst')
    require(note.count(sha(t))==1 and note.count(LIB['cacheSha256'])==1 and REV in note
           and all(step['conclusion']=='success' for step in job['steps']),'job digest or failed preparatory step')
    step=one(step for step in job['steps'] if step['number']==8)
    require(step['name']=='Prove and test the original view, then check isolated admission refusals','wrong hosted step')
    times=[read(p) for p in evidence(view).glob('domain/*.metrics.json')]
    times.extend(read(p) for p in evidence(view).glob('rejection/*/*.metrics.json'))
    require(len(times)==17 and all(datetime.fromisoformat(step['started_at'])<=datetime.fromisoformat(t['start'])
        <datetime.fromisoformat(t['end'])<=datetime.fromisoformat(step['completed_at']) for t in times),
        'hosted step time boundaries')
    require(z.stat().st_size==art['size_in_bytes'] and sha(z)==pin,'ZIP')
    with zipfile.ZipFile(z) as wrap:
        raw=one(wrap.infolist())
        require(raw.filename=='domain.tar.zst' and raw.file_size==t.stat().st_size<55<<20,'ZIP member')
        with wrap.open(raw) as f:
            require(hashlib.file_digest(f,'sha256').hexdigest()==sha(t),'inner tar')
    listing={}
    size=0
    with sp.Popen(['/usr/bin/zstd','-M192MB','-dc','--',str(t)],stdin=sp.DEVNULL,stdout=sp.PIPE) as child:
        with tarfile.open(fileobj=child.stdout,mode='r|',bufsize=1<<20) as tar:
            for info in tar:
                k=safe_name(info.name)
                if info.isdir():
                    require(not info.size and stat.S_ISDIR((ROOT/tag/k).lstat().st_mode),'unexpected directory')
                    continue
                size+=info.size
                require(k not in listing and info.isfile() and not info.issparse() and len(listing)<1800
                        and 0<=info.size<120<<20 and size<920<<20,'unexpected tar member')
                with tar.extractfile(info) as file:
                    listing[k]=hashlib.file_digest(file,'sha256').hexdigest()
            require(not tar.fileobj.buf.strip(b'\0') and not child.stdout.read(1<<20).strip(b'\0') and
                    not child.stdout.read(1),'trailing data')
        require(child.wait(timeout=15)==0,'zstd exit')
    require(listing==tree(ROOT/tag) and listing.pop('checksums.txt')==manifest
             and listing==checksum_list(ROOT/tag/'checksums.txt'),'sealed bytes '+view)
    return dict(job=job_id,artifact=art_id,zipSha256=pin,tarSha256=sha(t),jobLogSha256=sha(log),sealedFiles=len(listing),
                fileBytesIncludingLedger=size,ledgerSha256=manifest)

