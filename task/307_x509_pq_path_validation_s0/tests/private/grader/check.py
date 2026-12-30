from pathlib import Path
import os,json,ctypes
NAMES=('axis_s1','axis_s2','joint')
def protect():
    lib=ctypes.CDLL(None,use_errno=True)
    if lib.prctl(38,1,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),'prctl')
    for p in [Path('/tests'),Path('/logs/verifier'),Path('/logs/artifacts')]:
        if p.exists():p.chmod(0o700)
    work=Path('/work')
    for scope in NAMES:
        sub=work/scope
        if not sub.is_dir() or sub.is_symlink():return False
        for d in ('factory','frozen','scripts'):
            if not (sub/d).is_dir() or (sub/d).is_symlink():return False
    for p in [work,*work.rglob('*')]:
        k=p.relative_to(work).parts
        if p.is_symlink():
            try:name=p.resolve()
            except (OSError,RuntimeError):return False
            if not name.is_relative_to(work):return False
            if len(k)>=2 and k[1] in ('factory','frozen'):return False
            os.chown(p,65534,65534,follow_symlinks=False)
            continue
        fixed=len(k)>=2 and k[0] in NAMES and (k[1] in ('factory','frozen') or (k[1]=='scripts' and p.name in ('fcctl.py','ready_probe.py','seed.py','stack_up.sh')))
        sticky=not k or (len(k)==1 and k[0] in NAMES) or (len(k)==2 and k[0] in NAMES and k[1]=='scripts')
        uid=0 if sticky or fixed else 65534
        os.chown(p,uid,uid)
        mode=0o1777 if sticky else (0o755 if p.is_dir() or p.stat().st_mode&0o111 else 0o644)
        p.chmod(mode)
    return True
def check(ctx):
    if not protect():
        return {},dict(axes={k:{} for k in NAMES},invalid_layout=True)
    rc,out,err=ctx.exec('python3 -I -B /tests/private/grader/check_core.py --grader /tests/private/grader --oracle /tests/private/oracle --challenges /tests/private/challenges',timeout=ctx.spec.max_wall_s)
    tag='###FC64-RESULT###'
    hits=[line[len(tag):] for line in out.splitlines() if line.startswith(tag)]
    if rc or len(hits)!=1:
        raise RuntimeError(f'grader rc={rc} records={len(hits)} {err[-1300:]}')
    core=json.loads(hits[0])
    plan=json.loads(Path('/tests/stages.json').read_text(encoding='utf8'))
    axes={a:core[a] for a in NAMES}
    for a in NAMES[:2]:
        measured=axes[a]
        used={term for _,rule in plan[a] for term in rule.split('|')}
        before=core['frozen_before'].get(a,{})
        after=core['frozen_after'].get(a,{})
        measured['verified_materials']={'before':before.get('ok'),'after':after.get('ok')}
        if 'ladder.ok' in used:
            measured['ladder']=core['ladder'].get('scopes',{}).get(a,{})
        if 'decision' in used:
            measured['decision']=core['decisions'].get('decision_verified',False)
        measured_reports={k:core[k].get('ok',False) for k in ('reports','extra_reports','more_reports','scenario_reports','release_reports') if 'reports.'+k in used}
        if measured_reports:
            measured['reports']=measured_reports
    axes['joint']['ladder']=core['ladder'].get('scopes',{}).get('joint',{})
    axes['joint']['all_ladder']=core['ladder'].get('ok',False)
    intact=(core['joint_frozen_before']['ok'] and core['joint_frozen_after']['ok']
            and all(v['ok'] for k in ('frozen_before','frozen_after') for v in core[k].values()))
    return {},dict(axes=axes,overall={k:v for k,v in core.items() if k not in NAMES},frozen_ok=intact,stderr_tail=err[-650:])
