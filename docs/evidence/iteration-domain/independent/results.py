"""Independent attribution of each negative to its paired raw compiler transcripts."""
from native import *

RUN_CODE='gh-'+str(RUN)+'-1'
IDENTITY=dict(revision=REV,runId=RUN_CODE,releaseCredit=False)

def observed_units(name,limit):
    return dict(zip(CATEGORIES,[1,limit,1,limit+1,0,1],strict=True))[name]

def refusal_roster(v,folder):
    expected={'.bazelrc','MODULE.bazel','before.json','before.report.json','candidate.json',
       'change.diff','expectation.json','inputs.json','request.json','result.json','link/engine.error.json',
       'link/inputs.json','link/observed.json','link/program.json','link/program/diagnostics.json',
       'link/program/events.jsonl','link/program/spawns.json','link/upstream/events.jsonl',
       'link/upstream/receipt.json','link/upstream/spawns.json'}
    expected.update('input/'+k for k in MAP['views'][v]['generated'])
    for stage in ('before','engine'):
        expected.update(stage+'.'+s for s in ('command.json','environment.json','exit','log','metrics.json','time'))
    for stage in ('program-graph','program/launch','upstream/upstream'):
        expected.update('link/'+stage+'.'+s for s in ('command.json','exit','log','metrics.json','samples'))
    actual={str(f.relative_to(folder)) for f in folder.rglob('*') if not f.is_dir()}
    require(actual==expected,'unexpected retained control files')
    for path in actual:
        with (folder/path).open('rb') as f:
            require(f.read(4)!=b'\x7fELF','retained binary under a control filename')

def failure(v,folder,spec,goal,events,commands,proof,observed):
    refusal_roster(v,folder)
    link=folder/'link'
    case=spec['case']
    fn=spec['function']
    limit=LIMITS[v]
    require(not (folder/'failure.log').exists() and
        not any((link/k).exists() for k in ('products','engine.json','tests','tests.json','testlogs','dev')),
        'unrelated failure or publication')
    same(read(link/'engine.error.json'),dict(stage='program',exitCode=1,timeout=False,log='program/launch.log',
         message='Bazel process exited with status 1'),'infrastructure failure')
    line=41 if fn=='admit' else 49
    span=dict(path=MAIN,line=line,column=1,endColumn=2,endLine=line)
    details=one(observed)['details']
    tick=chr(96)
    title=tick+fn+tick+" has goals that its tactic doesn't prove"
    diagnosis=dict(function=fn,generatedSpan=span,goals=[goal],kind='openGoal',logRef='program/launch.log',
               message=title,phase='proof',details=details)
    same(observed,[diagnosis],'proof attribution')
    same(read(link/'observed.json'),observed,'persisted diagnostics')
    lines=details.splitlines()
    require(lines[:5]==['error: '+title,'  --> '+MAIN+':'+str(line)+':1','   |',
               str(line)+' | '+text(folder/'input'/MAIN).splitlines()[line-1],'   | ^'] and
            [s for s in lines if s.startswith('    goal ')]==[
             '    goal '+goal['id']+', line '+str(goal['line'])+' : '+goal['statement']]
            and details.count('-- The hypotheses hold, and the goal fails')==1
            and details.endswith(' known = grind_qf\n'),'rendered proof location or obligation')
    transcript=details+'\nfound 1 error\n'
    require(proof['transcript']==transcript and 'validationTranscript' not in proof,'compiler transcript identity')
    witness=observed_units(case,limit)
    path='known.args.a.now.units' if fn=='admit' else 'known.fields_of-cmd.field-0.units'
    assignment=tick+path+tick+' = '+tick+str(witness)+tick
    require(details.count(assignment)==1 and
            re.findall(r'known\.[^\x60]*?units\x60 = \x60([0-9]+)\x60',details)==[str(witness)],
            'ambiguous renderer example')
    if fn=='admit':
        truth_value=truth(limit,witness)['allowed']
        require(truth_value is (case=='missing-allow') and
           '= '+tick+'std.Bool.'+str(truth_value).lower()+tick in details and
           'compare known.args.a.now.units '+str(limit)+tick in details,'outcome counterexample')
    else:
        require('record {units = '+str(witness)+'}' in details and
             tick+'known.proven_valid_admit.result'+tick+' = '+tick+'std.Bool.'+
             str(1<=witness<=100).lower()+tick in details,'dispatcher counterexample')
    raw=text(link/'program/launch.log')
    require(raw.count('\nerror: ')==raw.count('found 1 error\n')==raw.count(transcript)==2 and
            sum(s.startswith('ERROR: ') for s in raw.splitlines())==3 and
            raw.splitlines().count('ERROR: Build did NOT complete successfully')==1
            and not re.search(r'^(?:FATAL|WARNING|panic|antt):',raw,re.M),'unexpected failure or extra diagnostic')
    actions=unique_map(proof['actions'],'output')
    for target,primary in [(TARGET,APP+'.theorem'),(TEST,APP+'.tests.theorem')]:
        event=one(r for r in events if 'action' in r and r['action']['label']==target)
        action=event['action']
        failure=action['failureDetail']
        when=DTS(action['startTime'])
        start=DTS(actions[primary]['metrics']['startTime'])
        record=event['id']['actionCompleted']
        require(record['primaryOutput']==primary and record['label']==target and
                action['type']=='RattleTheorem' and action['exitCode']==1 and
                failure['spawn']==dict(code='NON_ZERO_EXIT',spawnExitCode=1)
                and action['commandLine']==commands[primary] and
                0<=(when-start).total_seconds()<0.001 and when<DTS(action['endTime'])
                and DTS(action['endTime'])<=DTS(proof['invocation']['finish']),'failed action provenance')
        prefix=': Checking the theorem of '+target+' failed: (Exit 1): '+failure['message']+'\n'
        require(raw.count(prefix+transcript)==1,'missing or altered transcript for '+target)
    return span,witness

def case_audit(v,case=None):
    folder,req,flat,wrapper,spec,goal=authorize(v,case)
    link=folder/'link'
    upstream=read(link/'upstream/receipt.json')
    invocation(link,req,'upstream',upstream,wrapper)
    cache_check(link,upstream)
    if case:
        doc=read(link/'program/diagnostics.json')
        require(doc['upstreamReceiptSha256']==sha(link/'upstream/receipt.json'),'negative cache receipt')
        proof=doc['failure']
    else:
        engine=read(link/'engine.json')
        require(engine['kind']=='BUILT' and not (link/'engine.error.json').exists(),'positive outcome')
        same(engine['upstream'],upstream,'positive cache receipt')
        proof=engine['program']
    events=invocation(link,req,'program',proof,wrapper,bool(case))
    bound,commands=program_check(v,link,flat,proof,bool(case))
    require(DTS(upstream['invocation']['finish'])<DTS(proof['invocation']['start']),'early program')
    ids=dict(invocation=proof['invocation']['invocationId'],upstream=upstream['invocation']['invocationId'])
    evidence_refs=['before.report.json','engine.log','request.json','inputs.json','link/program.json',
       'link/upstream/receipt.json','link/upstream/spawns.json','link/upstream/events.jsonl',
       'link/program/spawns.json','link/program/events.jsonl','link/program/launch.log']
    traces=dict(programActions=len(bound),freshTheorems=sum(r['mnemonic']=='RattleTheorem' for r in bound.values()),
            logicalErrors=int(bool(case)),externalHits=upstream['reused'],**ids)
    if case:
        span,witness=failure(v,folder,spec,goal,events,commands,proof,doc['diagnostics'])
        expected=dict(**IDENTITY,**ids,view=v,case=case,limit=LIMITS[v],main=flat[MAIN],
               expectation=sha(folder/'expectation.json'),change=sha(folder/'change.diff'),
               binding=sha(folder/'before.report.json'),violation=spec['violation'],
               inputs=sha(folder/'inputs.json'),diagnostics=sha(link/'program/diagnostics.json'),
               validationFailed=True,goal=goal,span=span)
        same(read(folder/'result.json'),expected,'case summary')
        traces.update(case=case,plannedUnits=spec['units'],renderedUnits=witness,
               failedTheorems=[TARGET,TEST],verdict=False,publication=False,
               sourceLine=spec['line'],goal=goal,sourceSha256=flat[MAIN],diagnosticSpan=span)
        evidence_refs.extend(['expectation.json','change.diff','result.json','link/engine.error.json',
                'link/program/diagnostics.json','link/observed.json'])
    else:
        tests=engine['tests']
        tevents=invocation(link,req,'tests',tests,wrapper)
        require(DTS(proof['invocation']['finish'])<DTS(tests['invocation']['start']),'tests precede program')
        suites=native_tests(v,link,flat,engine,tevents)
        elf=proof['archivedSha256']
        same(tree(link/'products'),{'admission':elf,'admission.verdict':elf},'unexpected publication')
        expected=dict(**IDENTITY,variant=v,limit=LIMITS[v],status='OBSERVED',invocation=ids['invocation'],
             source=sha(folder/'source.json'),generated=sha(folder/'files.json'),sha256=elf,suites=suites,
             engine=sha(link/'engine.json'),audit=sha(folder/'after.report.json'))
        same(read(folder/'summary.json'),expected,'positive summary')
        ids.update(tests=tests['invocation']['invocationId'])
        traces.update(tests=ids['tests'],suites={k:len(rows) for k,rows in suites.items()},
            verdictAndElf=elf,sourceSha256=flat[MAIN],verdict=True,publication=True)
        evidence_refs.extend(['after.report.json','link/engine.json','summary.json','link/tests.json',
            'link/tests/spawns.json','link/tests/events.jsonl','link/tests/launch.log',
            'link/testlogs/app/admission_test/test.log','link/testlogs/runtime/runtime_test/test.log'])
    traces['sha256']={s:sha(folder/s) for s in evidence_refs}
    return traces,set(ids.values()),req['workspace'],wrapper

def view_audit(v):
    e=evidence(v)
    require(text(e/'variant.txt')==v+'\n' and text(e/'run-id')==RUN_CODE+'\n'
        and not data(e/'controller-status.log'),'modified controller or wrong variant')
    require({p.name for p in (e/'rejection').iterdir()}=={'summary.json',*CATEGORIES},'negative coverage')
    ordered_stages=[(e/'domain',k) for k in ('generate-reference','generate-candidate','before','engine','after')]
    ordered_stages.extend((e/'rejection'/case,k) for case in CATEGORIES for k in ('before','engine'))
    times=[read(loc/(stage+'.metrics.json')) for loc,stage in ordered_stages]
    require(all(DTS(a['end'])<=DTS(b['start']) for a,b in zip(times,times[1:])),'overlapping stages')
    source=semantics(v)
    case_records={}
    positive,ids,place,timing=case_audit(v)
    sites={place}
    results={}
    for name in CATEGORIES:
        observed,identifiers,workspace,elapsed=case_audit(v,name)
        require(len(identifiers)==2 and not ids&identifiers and workspace not in sites and
            DTS(timing['end'])<DTS(elapsed['start']),'workspace or invocation reuse')
        ids.update(identifiers)
        sites.add(workspace)
        results[name]=observed['sha256']['result.json']
        case_records[name]=observed
    before={k:positive[k] for k in ['invocation','upstream','tests','verdictAndElf']}
    before.update(summary=positive['sha256']['summary.json'])
    require(len(ids)==15 and len(sites)==7,'view isolation')
    expected=dict(**IDENTITY,view=v,limit=LIMITS[v],policyMap=MAP_PIN,status='OBSERVED',
             controller=sha(e/'proven.sha256'),positive=before,results=results)
    same(read(e/'rejection/summary.json'),expected,'complete negative set')
    return dict(policy=source,domain=positive,rejection=case_records,
             rejectionSummarySha256=sha(e/'rejection/summary.json')),ids

