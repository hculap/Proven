"""Independent counterexamples, isolated input deltas, policy reports and native invocation requests."""
from policy import *
import math

def counterexample(name,limit):
    require(name in CATEGORIES and limit in LIMITS.values(),'unregistered negative')
    reason={'contradiction':'The added bound excludes all valid inputs.',
        'equality':'Only the inclusive boundary is excluded.',
        'missing-allow':'The handler denies every valid input.',
        'missing-deny':'The handler allows every valid input.',
        'commit-invalid':'The dispatcher commits despite the read-only rule.',
        'commit-valid':'The dispatcher commits despite the read-only rule.'}[name]
    sample=dict(zip(CATEGORIES,[1,limit,limit,limit+1,0,limit],strict=True))[name]
    required=truth(limit,sample)
    function='dispatch'
    if name in CATEGORIES[:2]:
        original=PERMITTED[0]
        condition='a.now.units ≤ 0' if name=='contradiction' else f'a.now.units ≢ {limit}'
        predicate='specs.ValidArgs_admit a.now × ('+condition+')'
        change='requires args { '+predicate+' }'
        clause='admit-o-requires-clause-args'
        statement='⟦'+predicate+'⟧ where a = { now = fields_of-cmd.field-0; }'
        line,goal=42,59
        violation=dict(kind='theorem',message='stale typed prefix or incomplete instance metadata',
                       operationId=None,path='instance.json',line=None)
        excluded=[n for n in range(1,101) if (n>0 if name=='contradiction' else n==limit)]
        require(len(excluded)==(100 if name=='contradiction' else 1) and sample in excluded
               and required['effect']=='Ran_admit','precondition witness')
    elif name in CATEGORIES[2:4]:
        function='admit'
        original=f'allowed: a.units <= {limit}'
        positive=name=='missing-deny'
        change='allowed: '+str(positive).lower()
        clause='returns-clause-limit'
        statement='⟦specs.Within a.now result⟧ where a = args.a, result = GateResult-make-Decided { allowed = '+str(positive).lower()+'; }'
        line=goal=45
        violation=dict(kind='source',message='wrong assembled body, header or source span',
                       operationId='admit',path=None,line=None)
        require(required['effect']=='Ran_admit' and required['allowed'] is not positive,'business outcome witness')
    else:
        invalid=name=='commit-invalid'
        effect='NoCall' if invalid else 'Ran_admit(a, o)'
        original='commit: false, effect: Effect::'+effect
        change='commit: true, effect: Effect::'+effect
        clause='returns-then-not-proven_valid_admit-clause-step' if invalid else 'returns-clause-step'
        term='NoCall' if invalid else 'Ran_admit fields_of-cmd.field-0 admit-o.result'
        statement=('⟦specs.Step s cmd result⟧ where s = args.s, cmd = args.cmd, result = '
                  '{ after = args.s; commit = true; effect = Effect-make-'+term+'; }')
        line,goal=(57,57) if invalid else (60,62)
        violation=dict(kind='result',message='unexpected dispatch implementation',operationId=None,path=MAIN,line=53)
        require(not required['commit'] and required['effect']==effect.split('(')[0],'effect witness')
    spec=dict(case=name,units=sample,state='Seed',required=required,limit=limit,line=line,path=MAIN,
              changed=change,original=original,function=function,goal=clause,goalLine=goal,
              violation=violation,consequence=reason)
    return spec,dict(id=clause,line=goal,statement=statement)

def delta(v,name):
    e=evidence(v)
    ref=e/'domain/reference'
    path=e/'rejection'/name
    before=text(ref/MAIN)
    spec,goal=counterexample(name,LIMITS[v])
    old=spec['original']
    new=spec['changed']
    row=spec['line']-1
    lines=before.splitlines(keepends=True)
    require(before.count(old)==1 and lines[row].count(old)==1,'ambiguous control site')
    source=before.replace(old,new).encode()
    changed=source.decode().splitlines(keepends=True)
    require(len(changed)==len(lines) and [i for i in range(len(lines)) if lines[i]!=changed[i]]==[row],
            'additional changed source line')
    edited={**MAP['views'][v]['generated'],MAIN:digest(source)}
    require(tree(path/'input')==edited==read(path/'candidate.json') and
            data(path/'input'/MAIN)==source and
            ''.join(unified_diff(lines,changed,'approved/'+MAIN,'candidate/'+MAIN)).encode()==data(path/'change.diff'),
            'expected source delta '+name)
    same(read(path/'expectation.json'),spec,'case and witness '+name)
    return spec,goal,edited

def process(folder,stage,exit):
    metrics=read(folder/(stage+'.metrics.json'))
    require(metrics['timeout'] is False and metrics['exitCode']==int(data(folder/(stage+'.exit')))==exit
          and metrics['logSha256']==sha(folder/(stage+'.log'))
          and math.isfinite(metrics['elapsedSeconds']) and metrics['elapsedSeconds']>0
          and datetime.fromisoformat(metrics['start'])<datetime.fromisoformat(metrics['end']),
          'native process identity '+str(folder)+'/'+stage)
    return metrics

def harness(folder,stage,test,env):
    process_metrics=process(folder,stage,0)
    request=read(folder/(stage+'.command.json'))
    expected=dict(argv=[str(WORK/'engine-tests'),'--ignored','--exact',test,'--nocapture'],cwd=str(WORK),
                  stdinSha256=None,timeoutSeconds=2400 if stage=='engine' else 120)
    same(request,expected,'test adapter argv')
    same(read(folder/(stage+'.environment.json')),env,'test adapter environment')
    lines=text(folder/(stage+'.log')).splitlines()
    require(lines.count('test '+test+' ... ok')==1 and lines.count('running 1 test')==1
           and sum(line.startswith('test result: ok. 1 passed; 0 failed; 0 ignored;') for line in lines)==1,
           'different adapter outcome '+stage)
    return process_metrics

def binding(v,folder,remote,phase,case):
    fixed=WORK/'evidence/domain'
    out=dict(trusted=str(HOST/'tests/iteration-domain'/v),files=str(fixed/'files.json'),
             candidate=str(remote/('input' if case else 'candidate')),
             reference=str(fixed/'reference'),output=str(remote/(phase+'.report.json')))
    if phase=='after': out.update(workspace=str(WORK/'admission/module'))
    same(read(folder/(phase+'.json')),out,'trusted inputs '+phase)
    timing=harness(folder,phase,'engine::tests::sensitivity::authorized_comparison',
                  {'PROVEN_COMPARISON_REQUEST':str(remote/(phase+'.json'))})
    expected=read(evidence(v)/'domain/before.report.json')
    if case: expected['violation']=case['violation']
    if phase=='after':
        engine=read(folder/'link/engine.json')
        expected['build']=dict(program=engine['program'],tests=engine['tests'])
    same(read(folder/(phase+'.report.json')),expected,'expected binding disposition')
    return timing

def authorize(v,case=None):
    e=evidence(v)
    if case:
        spec,goal,files=delta(v,case)
        folder=e/'rejection'/case
        remote=WORK/'evidence/rejection'/case
        trusted='engine::tests::authorized_program_failure'
    else:
        spec=goal=None
        folder=e/'domain'
        remote=WORK/'evidence/domain'
        files=MAP['views'][v]['generated']
        trusted='engine::tests::authorized_guest'
        baseline=HOST/'tests/iteration-domain'/v
        for role,src in (('reference',baseline),('candidate',remote/'source')):
            harness(folder,'generate-'+role,'generation::generality::tests::export',
              dict(PROVEN_G7_NATIVE='1',PROVEN_G7_OUTPUT=str(remote/role),PROVEN_G7_PROJECT=str(src),
                  PROVEN_G7_POLICY=str(baseline)))
    initial=binding(v,folder,remote,'before',spec)
    engine=harness(folder,'engine',trusted,{'PROVEN_ENGINE_REQUEST':str(remote/'request.json')})
    require(datetime.fromisoformat(initial['end'])<=datetime.fromisoformat(engine['start']),
          'comparison did not precede isolated execution')
    if not case:
        final=binding(v,folder,remote,'after',None)
        require(datetime.fromisoformat(engine['end'])<=datetime.fromisoformat(final['start']),'early positive replay')
    req=read(folder/'request.json')
    if case:
        base=Path(req['workspace']).parent
        require(base.parent==WORK and re.fullmatch('rejection-'+case+'-[a-z0-9_]{8}',base.name),'isolated request')
    else:
        base=WORK/'admission'
    expected=dict(workspace=str(base/'module'),home=str(base/'home'),evidence=str(remote/'link'),
        compilerSha256=PIN,libraryLock=str(HOST/'toolchain/library.lock.json'),cacheArchiveSha256=LIB['cacheSha256'],
        name='admission',inputs=str(remote/'inputs.json'),
        tools=dict(kind='prepared',upstream=str(WORK/'upstream/rattle'),bazelSha256=BAZEL,
           bazel=str(WORK/'home/.cache/bazelisk/downloads/sha256'/BAZEL/'bin/bazel'),
           repositoryCache=str(WORK/'home/.cache/bazel/_bazel_runner/cache/repos/v1')))
    if not case: expected['tests']=str(remote/'expected-tests.json')
    same(req,expected,'prepared tool and workspace binding')
    props=text(folder/'.bazelrc')
    own='common --repo_contents_cache='+str(base/'home/repos')+'\n'
    template='common --repo_contents_cache='+str(WORK/'admission/home/repos')+'\n'
    require(props.count(own)==1 and digest(props.replace(own,template).encode())=='4a61efd03e200ad828975d7b2edebac4c9140fd7dbb299e4d49600d073f0a887'
          and sha(folder/'MODULE.bazel')=='ebebb5ca3839a19dcda0ed3601af5ccf847acbec73c3d7f23ac0c956520d45d7',
          'build configuration')
    mapping=dict(app=slice_map(files,'app/'),runtime=MAP['shared']['runtimeInputs'])
    same(read(folder/'inputs.json'),mapping,'compiler source declarations')
    same(read(folder/'link/inputs.json'),mapping,'observed compiler inputs')
    flat={area+'/'+k:v for area,rows in mapping.items() for k,v in rows.items()}
    seals='authorized request '+sha(folder/'request.json')+' inputs '+sha(folder/'inputs.json')+' library '+MAP['shared']['libraryLockSha256']
    lines=text(folder/'engine.log').splitlines()
    require(lines.count(seals)==1 and (lines.count('authenticated 1 ordinary errors')==1 if case else
            lines.count('suites '+sha(folder/'expected-tests.json'))==1),'adapter confirmation')
    return folder,req,flat,engine,spec,goal

