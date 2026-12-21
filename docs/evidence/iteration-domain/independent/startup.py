"""Separate the initial external cache check from the program-facing invocations."""
from native import *

def repository_cache(v):
    rows=checksum_list(evidence(v)/'repository-cache.sha256')
    result=[]
    for path,h in rows.items():
        require(path.startswith('home/.cache/bazel/_bazel_runner/cache/repos/v1/'),'repository cache scope')
        normalized=re.sub(r'(/contents/[a-f0-9]{64}/)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}(?=[./])',
                          r'\1<UUID>',path)
        result.append((normalized,h))
    return sorted(result)

def startup(v):
    e=evidence(v)
    stage=e/'upstream'
    m=process(stage,'upstream',0)
    events=list(json_stream(stage/'events.jsonl'))
    start=one(r['started'] for r in events if 'started' in r)
    finish=one(r['finished'] for r in events if 'finished' in r)
    inside(m,dict(start=start['startTime'],end=finish['finishTime']))
    job=one(x for x in read(ROOT/'jobs.json')['jobs'] if x['id']==FILES[v][0])
    step=one(x for x in job['steps'] if x['number']==6)
    require(DTS(step['started_at'])<=DTS(m['start'])<DTS(m['end'])<=DTS(step['completed_at']),
          'preparation outside guest step')
    uid=start['uuid']
    require(str(UUID(uid))==uid and start['buildToolVersion']=='9.3.1' and start['command']=='build'
         and start['workspaceDirectory']==start['workingDirectory']==str(WORK/'external')
         and finish['overallSuccess'] is True and finish['exitCode']==dict(name='SUCCESS')
         and not any('action' in e for e in events),'initial cache probe')
    remote=WORK/'evidence/upstream'
    flags=['--invocation_id='+uid,'--execution_log_json_file='+str(remote/'spawns.json'),
           '--build_event_json_file='+str(remote/'events.jsonl'),'--disk_cache='+str(WORK/'upstream-cache')]
    same(read(stage/'upstream.command.json'),dict(argv=ROLL+['build']+OPTIONS+flags+TARGETS['upstream'],
          cwd=str(WORK/'external'),stdinSha256=None,timeoutSeconds=5400),'initial cache command')
    require(cache_check(e,read(e/'domain/link/upstream/receipt.json'))==56,'initial external products')
    actions=[]
    for r in json_stream(stage/'spawns.json'):
        if r['mnemonic'].startswith('Rattle'):
            actions.append(dict(cacheHit=True,outputs=r['listedOutputs'],owner=r['targetLabel'],
                           runner='disk cache hit',step=r['mnemonic']))
    require(len(actions)==51,'startup Rattle action roster')
    products=dict(LIB['library']['logic.json'])
    products.update({k:v for k,v in LIB['library']['proof-products.json'].items()
                     if k.endswith(('.contracts','.typing','.theorem'))})
    receipt=read(stage/'reuse.json')
    receipt['actions'].sort(key=identity)
    same(receipt,dict(actions=sorted(actions,key=identity),counts=dict(executed=0,reused=len(actions)),
        lockSha256=PINS['libraryLockSha256'],logSha256=sha(stage/'spawns.json'),m0=LIB['runId'],
        m0Receipt=LIB['receiptSha256'],proofProducts=products),'startup reuse subset')
    require(all(sha(CODE/k)==v for k,v in LIB['provenInputs'].items()) and
          identity(LIB['library'])==LIB['librarySha256'] and
          sha(e/'external.sha256')=='2d56beed89a7727965fdbdd0d11477c808af3aacf6f4d72dea6fe6630ca954a7' and
          sha(e/'inspect.sha256')=='a128c098825d184e07b6ea8bfd0c11faf69b091198abb4509976787bf6d5b703'
          and sha(e/'guest-image.sha256')=='9ae5ac7f040282e954bc3c9a5cca17e3c129329bec7dc0559fc8db9ab2c4d133'
          and checksum_list(e/'guest-image.sha256')=={'evidence/guest-image.jsonl':sha(e/'guest-image.jsonl')},
          'guest or tool input drift')
    permissions=read(e/'permissions.json')
    require('TracerPid:\t0' in permissions['process'] and 'NoNewPrivs:\t1' in permissions['process'],
            'unexpected tracer or guest privileges')
    private=read(e/'domain/cache.json')
    require(Counter(k.split('/')[0] for k in private)==Counter(cas=7897,ac=56)
          and all(k.split('/')[-1]==h for k,h in private.items() if k.startswith('cas/')),'prepared cache map')
    common=repository_cache(v)
    same(common,repository_cache('baseline'),'repository cache divergence')
    positive=text(e/'domain.log')
    track=text(e/'rejection.log')
    require(track.count(positive)==1 and track.count('engine::tests::authorized_program_failure')==6
          and track.count('engine::tests::authorized_guest')==1 and
          track.count('engine::tests::sensitivity::authorized_comparison')==8
          and all(positive.count(x+': OK')==2 and track.count(x+': OK')==5 for x in
          ('engine-tests','home/bin/bazel','upstream/rattle/build/rattle',
             'rust-build/debug/proven-audit','rust-build/debug/proven-inspect')),'guest verification logs')
    return dict(invocation=uid,externalHits=56,rattleHits=len(actions),projectionSha256=UP,
          repositoryCacheEntries=len(common),normalizedRepositoryCacheSha256=identity(common),
          sha256={k:sha(e/k) for k in ['permissions.json','guest-image.sha256','inspect.sha256','external.sha256',
             'repository-cache.sha256','domain.log','rejection.log','upstream/reuse.json',
             'upstream/events.jsonl','upstream/spawns.json']})

