"""Independent source, rule, witness, authorization and isolated mutation checks."""
from auth import *
from difflib import unified_diff
import tomllib

MAIN='app/src/main.rt'
SPEC='app/specs/Lib.antt'
PROOF='app/proofs/Lib.antt'
TARGET='//app:admission'
TEST=TARGET+'.tests'
POLICIES=CODE/'toolchain/cli/inputs'
CATEGORIES=('contradiction','equality','missing-allow','missing-deny','commit-invalid','commit-valid')
BODY='bodies/admit.rt'
SITE='initial-returns-clause-examples known = specs.witnesses'
PERMITTED=('requires args { specs.ValidArgs_admit a.now }','ensures limit { specs.Within a.now result }')

def text(path):
    return data(path).decode('utf-8')

def truth(limit,n):
    valid=1<=n<=100
    return dict(after='Seed',commit=False,allowed=n<=limit if valid else None,
                effect='Ran_admit' if valid else 'NoCall')

def semantics(v):
    limit=LIMITS[v]
    folder=evidence(v)/'domain'
    src=folder/'source'
    ref=folder/'reference'
    frozen=MAP['views'][v]
    generated=tree(ref)
    sources=tree(src)
    require(frozen['limit']==limit and sources==frozen['sources']==read(folder/'source.json')==tree(CODE/'tests/iteration-domain'/v)
           and sha(folder/'source.json')==frozen['sourceLedgerSha256'] and
           generated==frozen['generated']==tree(folder/'candidate')==read(folder/'files.json')
           and sha(folder/'files.json')==frozen['generatedLedgerSha256'] and sha(folder/'closure.json')==frozen['closureSha256']
           and sha(folder/'before.report.json')==frozen['beforeSha256']
           and sha(folder/'inputs.json')==frozen['native']['applicationAndRuntimeInputsSha256']
           and sha(folder/'cache.json')=='0ff4d52a8e08bc9397cc7c5a391015c5a4c703d43e387e859f784c27ad0bb228',
           'source, policy or regeneration '+v)
    same(read(folder/'closure.json'),dict(main=generated[MAIN],spec=generated[SPEC],proof=generated[PROOF],
        instance=generated['instance.json'],witnesses=sources['specs/Witnesses.antt']),'closure '+v)
    available={k+'/iteration-'+v+'.json' for k in ('reviews','mutations','claims','checks','references')}
    require(frozen['installedPolicies'].keys()==available and
            all(sha(POLICIES/name)==pin for name,pin in frozen['installedPolicies'].items()),'policy parity')
    review=read(POLICIES/'reviews'/('iteration-'+v+'.json'))
    require(review['profile']=='general-v1' and review['project']==review['publication']=='admission' and
            review['baseline']=='validation/iteration/'+v and review['writable']==['proofs/Lib.antt'] and
            review['operator'] is None and review['required']==[1001,1002,1003] and
            {review[k] for k in ('claims','mutations','tests','reference')}=={x for x in available if not x.startswith('reviews/')},
            'authorization scope')
    declaration=tomllib.loads(text(src/'api.toml'))
    ir=read(ref/'ir.json')
    scalar={'Units':dict(base='u32',min=1,max=100)}
    permission={'Permission':{'allowed':'bool'}}
    same(declaration,dict(format=2,title='Admission limit',version='1.0.0',wire='general-v1',openapi='/openapi.json',
         scalar=scalar,model=permission,route={'admit':dict(get='/admit/{units}',path={'units':'Units'},ok='Permission',
                                                     access='none')}),'declaration '+v)
    op,schema=ir['operations']
    require(ir['scalar']==scalar and ir['model']==permission and ir['state'] is None and
        ir['profile']==ir['wire']=='general-v1' and op['access']==schema['access']=='none' and
        op['operationId']=='admit' and op['template']=='/admit/{units}' and op['method']=='GET'
        and op['path']==dict(units='Units') and op['body'] is None and not op['query']
        and op['responses']['200']==['Permission'] and op['responses']['422']==['invalid_input']
        and op['claims']==['WithinLimit'] and not op['technical'] and schema['technical']
        and schema['operationId']=='openapi','typed route')
    openapi=read(ref/'openapi.json')
    raw=openapi['paths']['/admit/{units}']['get']
    query=one(raw['parameters'])
    require(generated['openapi.json']==generated['app/src/openapi.json']==sha(POLICIES/review['reference'])
         and query['required'] and query['name']=='units' and query['in']=='path'
         and query['schema']==dict(minimum=1,maximum=100,type='integer')
         and raw['responses']['200']['content']['application/json']['schema']=={'$ref':'#/components/schemas/Permission'}
         and '422' in raw['responses'],'OpenAPI declaration')
    anchor=one(read(POLICIES/review['claims'])['properties'])
    require(anchor['operationId']=='admit' and anchor['propertyId']=='WithinLimit' and anchor['symbol']=='admission::admit'
            and anchor['clause']=='limit' and anchor['source']==review['baseline']+'/specs/Contract.antt'
            and anchor['explanation'].endswith('at most '+str(limit)+'.'),'registered claim')
    main=text(ref/MAIN)
    spec=text(ref/SPEC)
    proof=text(ref/PROOF)
    body=text(src/BODY)
    prompts=text(src/'specs/Witnesses.antt')
    models=text(src/'specs/Models.antt')
    contract=text(src/'specs/Contract.antt')
    request=text(src/'tests/caller.rt')
    require(main.count(body.rstrip())==1 and body.strip()=='{\n    GateResult::Decided(Permission { allowed: a.units <= '+str(limit)+' })\n}'
         and main.splitlines()[41].strip()==PERMITTED[0] and main.splitlines()[42].strip()==PERMITTED[1]
         and main.count('ensures examples { specs.Coverage }')==1 and proof.count(SITE)==1
         and proof.startswith(text(src/'proofs/Lib.antt')) and main.count('let o = admit(&a);')==1
         and 'if !proven_valid_admit(&a)' in main and '(1 <= *value) & (*value <= 100)' in main
         and 'commit: false, effect: Effect::NoCall' in main and 'commit: false, effect: Effect::Ran_admit(a, o)' in main
         and 'ty-Units = G.scalar (G.bounded32 1 100)' in text(ref/'app/specs/G7Declaration.antt')
         and all(spec.count(x.strip())==1 for x in (prompts,models,contract))
         and 'Threshold = '+str(limit)+'\n' in contract and contract.count('Within x o = o ≡ Decided record { allowed = leb x.units Threshold }')==1
         and 'model_admit x = Decided record { allowed = leb x.units Threshold }' in models and
         'Rule_admit a result = Within a result' in spec and 'ValidArgs_admit a = G.Typed g7-app D.key_admit (g7-pack-admit a)' in spec
         and 'Edge_admit s c NoCall t w = (ValidArgs_admit c → ⊥) × (t ≡ s) × (w ≡ false)' in spec
         and 'Edge_admit s c (Ran_admit a result) t w = ((a ≡ c) × ValidArgs_admit a) × Rule_admit a result × (t ≡ s) × (w ≡ false)' in spec
         and 'Step s (Call_admit c) o = Edge_admit s c o.effect o.after o.commit' in spec,'generated meaning '+v)
    samples=[1,limit-1,limit,limit+1,100]
    expected={str(n):truth(limit,n)['allowed'] for n in samples}
    same(frozen['witnesses'],expected,'declared nonvacuity')
    require('Coverage = ValidState Seed' in prompts and 'witnesses = (refl,' in prompts
        and prompts.count('× ValidArgs_admit (sample')==len(samples)==request.count('match dispatch(initial(),')
        and text(ref/'app/src/witnesses.rt').count(request.strip())==1,'test or formal linkage')
    for n in samples:
        word=str(n<=limit).lower()
        predicate=f'× ValidArgs_admit (sample {n}) × Rule_admit (sample {n}) (Decided record {{ allowed = {word} }})'
        witness=f'(G.request-exact g7-app D.key_admit (g7-pack-admit (sample {n}))).0 refl, refl'
        assert_line='assert!('+('' if n<=limit else '!')+'answer.allowed);'
        check=f'match dispatch(initial(), Command::Call_admit(Args_admit {{ units: {n} }})).effect {{'
        section=request.split(check,1)[-1].split('match dispatch(',1)[0]
        require(prompts.count(predicate)==1 and prompts.count(witness)==1 and request.count(check)==1 and
                f'assert!(seen.units == {n});' in section and assert_line in section,'coverage '+v+str(n))
    binding_row=read(ref/'bindings.json')['admit']
    clause=one(binding_row['clauses'])
    require(binding_row['access']=='none' and binding_row['symbol']=='admission::admit'
         and binding_row['body']['sha256']==sources[BODY] and binding_row['dispatch']['commit']=='false'
         and binding_row['dispatch']['edge']=='Edge_admit' and binding_row['dispatch']['after']=='s'
         and binding_row['dispatch']['call']['line']==59 and binding_row['dispatch']['arguments']=='&a'
         and clause['generated']['line']==43 and clause['clause']==dict(id='limit',args=['a','result'],predicate='Within',
         properties=['WithinLimit'],consequence=False),'operation binding')
    audit=read(folder/'before.report.json')
    reference=audit['reference']
    op=one(x for x in reference['operations'] if x['operationId']=='admit')
    require(audit['build'] is audit['violation'] is None and reference['files']==generated
          and reference['declarationSha256']==sources['api.toml'] and reference['instanceSha256']==generated['instance.json']
          and reference['appSources']=={k:v for k,v in generated.items() if k.startswith('app/') and not k.endswith('BUILD.bazel')}
          and reference['variant']=='production' and reference['target']==TARGET
          and op['validator']=='proven_valid_admit' and op['bodySha256']==sources[BODY] and op['claims']==['WithinLimit']
          and op['line']==59 and op['caller']=='dispatch' and op['access']=='none','comparison baseline')
    return dict(sourceLedgerSha256=sha(folder/'source.json'),generatedLedgerSha256=sha(folder/'files.json'),
                closureSha256=sha(folder/'closure.json'),witnesses=expected,limit=limit,
                allowedValues=[1,limit],deniedValues=[limit+1,100],policyFiles=len(available))

def differences():
    result={}
    for left,right in [('baseline','edited'),('edited','repair')]:
        changes={}
        for category,field in [('sources','changedSourcePaths'),('generated','changedGeneratedPaths')]:
            a,b=[MAP['views'][v][category] for v in (left,right)]
            changes[category]=sorted(k for k in a if a[k]!=b[k])
            require(a.keys()==b.keys() and sorted(MAP['shared'][field])==changes[category],'unexpected cross-view changes')
        diff=[n for n in range(1,101) if truth(LIMITS[left],n)!=truth(LIMITS[right],n)]
        label=left+'To'+right.title()
        require(diff==MAP['shared']['expectedDifferences'][label],'decision delta')
        result[label]=dict(differingUnits=diff,**changes)
    return result

