"""Run from the private, offline review namespace only."""
from results import *
from startup import startup
import sys

def main():
    report=dict(**IDENTITY,source=sources(),views={},differences=differences())
    identifiers=set()
    preparations=set()
    for v in LIMITS:
        seal=archive(v)
        print(v,seal['sealedFiles'],'sealed files',file=sys.stderr,flush=True)
        check=startup(v)
        require(check['invocation'] not in preparations,'duplicate startup invocation')
        preparations.add(check['invocation'])
        record,ids=view_audit(v)
        require(not ids&identifiers,'repeated invocation across views')
        identifiers.update(ids)
        record.update(acquisition=seal,preparation=check)
        report['views'][v]=record
        print(v,len(ids),'invocations checked',file=sys.stderr,flush=True)
    require(len(identifiers)==45 and len(preparations)==3 and not identifiers&preparations,'incomplete action coverage')
    report['programScope']=dict(views=len(LIMITS),negatives=len(CATEGORIES)*len(LIMITS),
            distinctLinkedInvocations=len(identifiers),separateStartupInvocations=len(preparations))
    print(json.dumps(report,indent=2,sort_keys=True,ensure_ascii=False))

