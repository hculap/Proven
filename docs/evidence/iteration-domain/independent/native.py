"""Rebuild invocation, source, graph, cache and product relationships from raw traces."""
from guards import *
from uuid import UUID

DTS=datetime.fromisoformat
APP=BIN+'app/admission'
RUNTIME=BIN+'runtime/runtime'
PINS=MAP['shared']
UP='f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa'
TARGETS={'upstream':['@rattle//library/std','@rattle//bazel:checked_linux_logic'],
         'program':[TARGET],'tests':['//runtime:runtime_test','//app:admission_test']}
ROLL=['bazel','--nosystem_rc','--nohome_rc','--batch']
OPTIONS=['--define','checked=off','--lockfile_mode=error','--jobs=4']
ROSTER=['6069d0bf1bc50c07772c4e7133478aca8cc6040c1e8f87224898fafe04871e9c',
'8c573efb38b426685ce5cf073b8a604f1fbbb47588dd73a8b83d8759102a4fe8',
'c1fb8942fc5b62f6eaeb296c9e9bd1d2e9116249cd6eee75f48eb1ae6ddd5757',
'6009f9b34aeaaa366a2f70781baad608733dabfec74073346cba3ea5a5c52f82',
'13f5c7e9bdb554083250045c822ff2e18a015b10d7873d7c4fc6004003e3b92f',
'b10d0a3c70b90e626b5be04b3c40d973e4529c655ad73df0d8d3314fbf3ddf9d',
'ab8640a7192dc72f00edf23175a8897e764e9747ae6a2d70716c25e27db0abfe',
'bb392afab82020f2229993b886ad87d3e22a1b8fa98f218cd9f38f14b0ca0d16',
'd65c4ff4e3b2265812d15ece21a98a10d300f9282da9e876e2e4cede66ce903e',
'0bce91b900cb50d139d8d57d0bc11a354082ccd1a9b05c97d13095f245673049',
'd1720f0d22ee173538a73fed98ccce7aba2417b202b61c3b6298031d2c0a63c5']

def command(req,actual,argv,query):
    env=dict(HOME=req['home'],LANG='C.UTF-8',LC_ALL='C.UTF-8',PATH='/usr/bin:/bin',TZ='UTC')
    same(actual,dict(argv=argv,executable=req['tools']['bazel'],cwd=req['workspace'],
                    timeoutSeconds=300 if query else 5400,stdinSha256=None,environment=env),'Bazel command')

def inside(outer,inner):
    require(DTS(outer['start'])<=DTS(inner['start'])<DTS(inner['end'])<=DTS(outer['end']),'process interval')

def invocation(link,req,stage,receipt,wrapper,broken=False):
    ws=req['workspace']
    upstream=stage=='upstream'
    tests=stage=='tests'
    process_name=stage if upstream else 'launch'
    sub=link/stage
    tar=TARGETS[stage]
    info=receipt['invocation']
    uid=info['invocationId']
    require(str(UUID(uid))==uid and UUID(uid).version==4,'invocation UUID')
    cache='--disk_cache='+str(Path(ws).parent/'upstream-cache')
    folder=req['evidence']+'/'+stage+'/'
    files=['--invocation_id='+uid,'--execution_log_json_file='+folder+'spawns.json',
            '--build_event_json_file='+folder+'events.jsonl']
    cmd='test' if tests else 'build'
    flags=files+[cache] if upstream else [cache]+files
    command(req,read(sub/(process_name+'.command.json')),ROLL+[cmd]+OPTIONS+flags+tar,False)
    metrics=process(sub,process_name,int(broken))
    inside(wrapper,metrics)
    if not upstream:
        query='deps(set('+' '.join(tar)+'))' if tests else 'deps('+TARGET+')'
        stage_query=stage+'-graph'
        command(req,read(link/(stage_query+'.command.json')),ROLL+['aquery']+OPTIONS+
                [cache,'--include_commandline','--include_param_files','--output=jsonproto',query],True)
        graph_time=process(link,stage_query,0)
        inside(wrapper,graph_time)
        require(DTS(graph_time['end'])<DTS(metrics['start'])
                and graph_time['stdoutSha256']==sha(link/(stage+'.json')),'query to graph')
    events=list(json_stream(sub/'events.jsonl'))
    a=one(r['started'] for r in events if 'started' in r)
    b=one(r['finished'] for r in events if 'finished' in r)
    status='BUILD_FAILURE' if broken else 'SUCCESS'
    require(a['buildToolVersion']=='9.3.1' and a['uuid']==uid and a['command']==cmd
            and a['workspaceDirectory']==a['workingDirectory']==ws and
            one(r['id']['pattern']['pattern'] for r in events if 'pattern' in r['id'])==tar and
            b['exitCode']['name']==status and b['exitCode'].get('code',0)==int(broken)
            and b.get('overallSuccess',False) is (not broken),'BEP result')
    same(info,dict(workspace=ws,invocationId=uid,bazel='9.3.1',status=status,
           start=a['startTime'],finish=b['finishTime']),'receipt invocation')
    inside(metrics,dict(start=info['start'],end=info['finish']))
    require(len([r for r in events if 'action' in r])==(2 if broken else 0),'BEP action failures')
    for k,h in receipt['logs'].items():
        require(sha(link/safe_name(k))==h,'receipt log '+k)
    require({stage+'/spawns.json',stage+'/events.jsonl',stage+'/'+process_name+'.log'}<=receipt['logs'].keys(),
            'missing raw log')
    return events

def cache_check(link,receipt):
    require(receipt['compilerSha256']==PIN==LIB['compilerSha256']
            and receipt['libraryLockSha256']==PINS['libraryLockSha256']
            and receipt['cacheArchiveSha256']==LIB['cacheSha256']
            and receipt['executed']==0 and receipt['reused']==56,'upstream reuse')
    upstream_products={}
    observed={}
    for row in json_stream(link/'upstream/spawns.json'):
        k=one(set(row['listedOutputs'])&receipt['actions'].keys())
        target=row['targetLabel']
        kind=row['mnemonic']
        files=digests(row['inputs'])
        growth=digests(row['actualOutputs'])
        require(k not in observed and target.startswith('@@rattle+//') and row['exitCode']==0
            and row['runner']=='disk cache hit' and row['cacheHit'] is True and row['status']==''
            and all(p.startswith(('external/',BIN+'external/')) for p in list(files)+list(growth))
            and not (upstream_products.keys()&growth.keys()),'invalid external hit '+k)
        if kind.startswith('Rattle'): require(files[COMPILER]==PIN,k)
        if kind=='RattleLogic':
            same(dict(count=len(growth),sha256=identity(growth)),LIB['library']['logic.json'][k],'logic cache')
        env=unique([(item['name'],item['value']) for item in row['environmentVariables']])
        stamp=identity([target,kind,row['commandArgs'],env,row['listedOutputs'],files,growth])
        observed[k]=dict(target=target,mnemonic=kind,runner='disk cache hit',cacheHit=True,
                  startTime=row['metrics']['startTime'],inputs=len(files),outputs=len(growth),sha256=stamp)
        upstream_products.update(growth)
    same(observed,receipt['actions'],'external action list')
    require(len(observed)==56 and identity({k:r['sha256'] for k,r in observed.items()})==
        receipt['projectionSha256']==UP and upstream_products[COMPILER]==PIN and
        all(upstream_products[k]==v for k,v in LIB['library']['proof-products.json'].items()),'cache products')
    return len(observed)


def closure(plan,working,receipt,prior):
    published={}
    for primary,record in working.items():
        non_tree={p:h for p,h in record['outputs'].items() if '.cache/' not in p}
        require(primary in non_tree and not (non_tree.keys()&(published.keys()|prior.keys())),
                'unresolved or duplicated output')
        published.update(non_tree)
    same(receipt['products'],published,'recorded product list')
    edges={primary:{k:v for k,v in inputs.items() if k.startswith((BIN+'app/',BIN+'runtime/'))
                    and '.cache/' not in k} for primary,inputs in plan.items()}
    for k,nodes in edges.items():
        require(all(p in published and published[p]==h or p in prior and prior[p]==h for p,h in nodes.items()),
                'product dependency '+k)
    same(receipt['edges'],edges,'recorded dependency map')
    return published

def program_check(v,link,flat,proof,broken):
    expected=MAP['views'][v]['native']
    require(proof['compilerSha256']==PIN and proof['target']==TARGET,'wrong program target')
    inv=proof['invocation']
    bound=fresh_graph(link,'admission',broken,flat,DTS(inv['start']),DTS(inv['finish']))
    same(bound,unique_map(proof['actions'],'output'),'observed native actions')
    same(proof['sources'],{k:v for k,v in flat.items() if not k.endswith('/BUILD.bazel')},'source hashes')
    controls=text(CODE/'tests/iteration-rejection/records.py').split('COMMANDS = {',1)[1].split('}',1)[0]
    same(re.findall('"([0-9a-f]{64})"',controls),ROSTER,'fixed native command hashes')
    commands={}
    dependencies={}
    for r in json_stream(link/'program/spawns.json'):
        k=one(set(r['listedOutputs'])&bound.keys())
        commands[k]=r['commandArgs']
        dependencies[k]=digests(r['inputs'])
    require(sorted(map(identity,commands.values()))==sorted(ROSTER[:9] if broken else ROSTER),'native command set')
    errors={k for k,item in bound.items() if item['exitCode']}
    if broken:
        same(proof['sites'],{k:v for k,v in flat.items() if k.startswith('app/') and
            k.endswith(('.antt','.rt'))},'diagnostic sites')
        require(errors=={APP+'.theorem',APP+'.tests.theorem'} and proof['bodyFailed'] is False
            and proof['validationFailed'] is True and not any(k in growth['outputs']
                for growth in bound.values() for k in (APP,APP+'.verdict',*errors))
            and all(bound[k]['outputs'] and all(p.startswith(k+'.cache/') for p in bound[k]['outputs'])
                for k in errors),'program or theorem published despite refusal')
    else:
        require(not errors and proof['libraryLockSha256']==PINS['libraryLockSha256'] and
           proof['cacheArchiveSha256']==LIB['cacheSha256'] and
           sha(link.parent/'inputs.json')==expected['applicationAndRuntimeInputsSha256'],'positive source closure')
        products=closure(dependencies,bound,proof,{})
        require(products[APP]==products[APP+'.verdict']==sha(link/'products/admission')==
              sha(link/'products/admission.verdict')==proof['archivedSha256']==expected['verdictAndElfSha256']
              and data(link/'products/admission')[:6]==b'\x7fELF\x02\x01','ELF/verdict consistency')
        for role,suffix in [('bodies','.rtb'),('publish',''),('theorem','.theorem'),('verdict','.verdict')]:
            k=APP+suffix
            item=bound[k]
            same(expected['program']['binding'][role],
                dict(actionKey=item['actionKey'],inputMapSha256=item['inputsSha256'],productSha256=products[k]),
                'historically frozen native binding '+role)
        same(Counter(r['mnemonic'] for r in bound.values()),expected['program']['actions'],'native action profile')
    return bound,commands

def test_graph(link,flat,receipt,prior):
    start=DTS(receipt['invocation']['start'])
    stop=DTS(receipt['invocation']['finish'])
    plan=graph(link/'tests.json')
    required={base+'.tests.'+suffix for base in (APP,RUNTIME) for suffix in
               ['contracts','linked-theorem','rtb','rti','test-list']}
    required.update(base+infix+suffix for base in (APP,RUNTIME) for infix in
               ['_test_harness','_test_io_harness'] for suffix in ['','.rtb','.tests.theorem','.theorem','.verdict'])
    working={}
    dependencies={}
    runners=[]
    # These four hashes pin the additional test-only sources across this capture.
    auxiliary={'external/rattle+/bazel/harness/'+p:h for p,h in {
      'proofs/Lib.antt':'42249a2fd947612c876d528b49c2357ed312eb46bd0f3841087cc6fd88346e08',
      'plain.rt':'cfd04eaf9ca4cd33e5d34b967744bd476bcfce43d920358a20d28b15c3c26391',
      'protocol.rt':'ea45650b4c73b7af26e05054eae94541f00778085694d0ca1a68d936c6a48b2e',
      'with_io.rt':'e820fb077cbc7a1007690b28212b8a1a3ab6f12205b9216a74c5f4870604f250'}.items()}
    pinned={**auxiliary,**LIB['library']['proof-products.json'],**LIB['library']['theorems.json'],COMPILER:PIN}
    for r in json_stream(link/'tests/spawns.json'):
        require(r['exitCode']==0 and r['status']=='' and r['cacheHit'] is False
                and r['runner']=='processwrapper-sandbox' and start<=DTS(r['metrics']['startTime'])<=stop,
                'test spawn')
        if r['mnemonic']=='TestRunner':
            runners.append(r)
            continue
        k=one(set(r['listedOutputs'])&required)
        label,a,inputs,outputs=plan[k]
        require(k not in working and r['targetLabel']==label and a['mnemonic']==r['mnemonic']
                and a['arguments']==r['commandArgs'] and sorted(outputs)==sorted(r['listedOutputs']),
                'test build argv or target')
        files=digests(r['inputs'])
        growth=digests(r['actualOutputs'])
        match_paths(files,inputs)
        # An empty harness cache tree leaves no file in the spawn.
        populated={p:d for p,d in outputs.items() if not d or any(f.startswith(p+'/') for f in growth)}
        require(all(p.endswith('.cache') and '_test_' in p for p in outputs.keys()-populated.keys()),
                'empty non-harness tree')
        match_paths(growth,populated)
        if r['mnemonic']!='RattlePublish':
            require(files[COMPILER]==PIN and a['arguments'][0]==COMPILER,'test compiler')
        for path,h in files.items():
            if path in flat: require(flat[path]==h,'test source '+path)
            elif path in pinned: require(pinned[path]==h,'test library '+path)
            else: require(path.startswith((BIN+'app/',BIN+'runtime/',BIN+'external/','external/')),path)
        for base,pin in LIB['library']['logic.json'].items():
            if base not in a['arguments']: continue
            for prefix,kind in [(base+'/','logic.json'),('external/','logic-sources.json')]:
                values={p:h for p,h in files.items() if p.startswith(prefix) and p not in auxiliary}
                same(dict(count=len(values),sha256=identity(values)),LIB['library'][kind][base],'test logic')
        dependencies[k]=files
        working[k]=dict(target=label,mnemonic=a['mnemonic'],actionKey=a['actionKey'],runner=r['runner'],
           exitCode=0,inputsSha256=identity(files),inputCount=len(files),metrics=r['metrics'],output=k,outputs=growth)
    require(set(working)==required and len(runners)==4,'test roster')
    same(working,unique_map(receipt['actions'],'output'),'test action identity')
    closure(dependencies,working,receipt,prior['products'])
    return runners


def native_tests(v,link,flat,engine,events):
    tests=engine['tests']
    positive=engine['program']
    require(tests['programInvocation']==positive['invocation']['invocationId']
        and tests['programElfSha256']==positive['archivedSha256']
        and tests['programReceiptSha256']==ordered(positive),'program identity in tests')
    expected={**read(CODE/'framework/runtime-tests.json'),
              **read(CODE/'tests/iteration-domain'/v/'policy/unit.json')}
    same(read(link.parent/'expected-tests.json'),expected,'test roster')
    expected_pins=MAP['views'][v]['native']['tests']
    runners=test_graph(link,flat,tests,positive)
    same(Counter(a['mnemonic'] for a in tests['actions']+runners),expected_pins['actions'],'test action profile')
    require(set(expected)==set(tests['suites'])==set(TARGETS['tests'])
            and len(expected[TARGETS['tests'][0]])==13
            and expected[TARGETS['tests'][1]]==['admission::witnesses::response']
            and text(link/'tests/launch.log').splitlines().count('Executed 2 out of 2 tests: 2 tests pass.')==1,
            'test disposition')
    summary={}
    for label,names in expected.items():
        status=one(e for e in events if 'testResult' in e and e['id']['testResult']['label']==label)
        result=status['testResult']
        require(result['status']=='PASSED' and not result.get('cachedLocally',False)
          and result['executionInfo']['strategy']=='processwrapper-sandbox'
          and all(status['id']['testResult'][k]==1 for k in ('attempt','run','shard')),'cached or repeated test')
        suite=tests['suites'][label]
        script=label[2:].replace(':','/')
        base=script.removesuffix('_test')
        sub=link/'testlogs'/script
        log='bazel-out/k8-fastbuild/testlogs/'+script+'/test.log'
        xml=log[:-3]+'xml'
        execute=one(r for r in runners if r['targetLabel']==label and r['commandArgs']==
                    ['external/bazel_tools/tools/test/test-setup.sh',script+'.sh'])
        convert=one(r for r in runners if r['targetLabel']==label and r['commandArgs']==
                    ['external/bazel_tools/tools/test/generate-xml.sh',log,xml,'0','0'])
        files=digests(execute['inputs'])
        files_root=BIN+script+'.sh.runfiles/_main/'
        require(digests(convert['inputs'])[log]==sha(sub/'test.log') and
                digests(convert['actualOutputs'])=={xml:sha(sub/'test.xml')},'test output provenance')
        actual=dict(label=label,passed=sorted(names),runner='processwrapper-sandbox',execution=execute['metrics'],
                xml=convert['metrics'],scriptSha256=files[files_root+script+'.sh'],
                runfilesSha256=identity(files),logSha256=sha(sub/'test.log'),xmlSha256=sha(sub/'test.xml'))
        for field,product in [('harnessSha256',script+'_harness'),('ioHarnessSha256',script+'_io_harness'),
                              ('testListSha256',base+'.tests.test-list')]:
            actual[field]=files[files_root+product]
            require(tests['products'][BIN+product]==actual[field],'harness runfiles')
        same(suite,actual,'test receipt')
        same(expected_pins['suites'][label],dict(count=len(names),harnessSha256=suite['harnessSha256'],
                logSha256=suite['logSha256'],xmlSha256=suite['xmlSha256']),'prior suite identity')
        raw=text(sub/'test.log')
        output=text(sub/'test.xml')
        require(raw.splitlines()[1:] == ['Executing tests from '+label,'-'*77]+
                ['ok      '+n for n in names]+[str(len(names))+' passed, 0 failed'] and
                '<testsuite name="'+script+'.sh" tests="1" failures="0" errors="0">' in output
                and raw.endswith('\n') and output.count('<![CDATA['+raw[:-1]+']]>')==1,'native test log')
        summary[label]=sorted(names)
    return summary

