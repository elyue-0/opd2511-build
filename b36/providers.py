#!/usr/bin/env python3
"""Build actual public source providers against B35's verified XNU objects; never link a boot image."""
import hashlib, importlib.util, json, os, re, shutil, subprocess, sys, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'b35'))
import bootstrap as b35

WANTED=set("_armcpu_sleep_last_cpu_off_rc _armcpu_sleep_stats _armcpu_smp_fail _armcpu_smp_psci_rc _armcpu_smp_step _corecrypto_kext_start _iceland_shutdown_arm _iceland_willshutdown_arm _native_legacy_display_late_probe _native_legacy_display_probe _native_ram_block_gpu_addon _native_ram_block_volume_seed _native_verified_block_manifest_sha384 _native_verified_block_root_authorized _native_verified_block_volume_device".split())

def need(ok,msg):
    if not ok: raise RuntimeError(msg)
def load_helper(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
def emit(tag,value):
    print(tag,json.dumps(value,sort_keys=True),flush=True)
def step(name,args,cwd,env,logs):
    p=logs/(name+'.log')
    print('B36_STEP_BEGIN',name,flush=True)
    with p.open('w') as f:
        sub=subprocess.Popen([str(i) for i in args],cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
        while True:
            try: rc=sub.wait(timeout=30); break
            except subprocess.TimeoutExpired: print('B36_STEP_RUNNING',name,p.stat().st_size,flush=True)
    out=p.read_text(errors='replace')
    print(out[-5000:],flush=True)
    print('B36_STEP_EXIT',name,rc,flush=True)
    return {'rc':rc,'log_sha256':b35.sha(p)}
def nm(path,option,global_only=True):
    p=subprocess.run(['xcrun','nm',*(['-g'] if global_only else []),option,'-j',str(path)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    need(p.returncode==0, 'nm failed '+path.name+': '+p.stderr[-500:])
    return {l.strip() for l in p.stdout.splitlines() if l.startswith('_')}
def main():
    rd=Path(sys.argv[1]).resolve()
    summary=Path(sys.argv[2]).read_text(errors='replace')
    result_lines=[l.split('B35_RESULT ',1)[1] for l in summary.splitlines() if l.startswith('B35_RESULT ')]
    need(len(result_lines)==1,'missing unique B35 result')
    base=json.loads(result_lines[0])
    need(base['status']=='B35_XNU_BOOTSTRAP_OBJECTS_PASS_LINK_HOLD' and base['link_missing']==0 and base['returncode']!=0,'B35 evidence not expected')
    need('canonical_sha256 c7d86f9e38fd951d039dd35ab57136bcea120d8613c03f341ca746935714d012' in summary,'patched tree drift')
    uni=rd/'unixnu'; board=rd/'board'
    obj=uni/'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    link=obj/'link.filelist'
    need(b35.sha(link)==base['link_sha256'],'link input record changed')
    b35log=(rd/'bootstrap.log').read_text(errors='replace')
    block=b35log.rsplit('Undefined symbols for architecture',1)[-1].split('ld: symbol(s) not found',1)[0]
    missing=set(re.findall(r'^\s*"(_[^"]+)", referenced from:',block,re.M))
    emit('B36_BASELINE_LINK_MISSING',sorted(missing))
    need(missing==WANTED,'baseline undefined symbol set changed')
    cfg=b35.config_for(uni,board)
    env={k:os.environ[k] for k in ('PATH','HOME','TMPDIR','DEVELOPER_DIR') if k in os.environ}
    env.update(cfg,LC_ALL='C',JOBS='3',ZERO_AR_DATE='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,UNIXNU_GENERATED_DIR=str(uni/'build/generated'))
    os.environ.update(GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
    pins=json.loads(Path(__file__).with_name('providers.json').read_text())
    env['UNIXNU_LIBPTHREAD_COMMIT']=pins['libpthread']['commit']
    env['UNIXNU_IOSTORAGEFAMILY_COMMIT']=pins['IOStorageFamily']['commit']
    stage=rd/'provider-checkouts';stage.mkdir()
    logs=rd/'b36-logs';logs.mkdir()
    report={'baseline':base,'providers':{},'staging':{},'source_mentions':{},'physical_handoff':'HOLD','link_qualified':False}
    for key,pin in pins.items():
        b35.LOCK['pins'][key]={k:pin[k] for k in ('repo','commit','tree')}
        dest=uni/pin['dest']
        try:
            path=b35.checkout(stage,key)
            dest.parent.mkdir(parents=True,exist_ok=True)
            if dest.exists():
                need(dest.is_dir() and not any(dest.iterdir()),'non-empty destination')
                dest.rmdir()
            path.rename(dest)
            report['staging'][key]={'status':'PASS','commit':pin['commit'],'tree':pin['tree'],'path':pin['dest']}
            print('B36_PIN_PASS',key,pin['commit'],pin['tree'],flush=True)
        except Exception as e:
            report['staging'][key]={'status':'HOLD','reason':str(e)}
            print('B36_PIN_HOLD',key,str(e),flush=True)
    # Source mentions are evidence of location only, not exported definitions.
    for key,path in [('board',board),('xnu-patched',uni/'.cache/xnu-work'),*((k,uni/p['dest']) for k,p in pins.items() if report['staging'][k]['status']=='PASS')]:
        expr='|'.join(s[1:] for s in sorted(WANTED))
        p=subprocess.run(['git','-C',str(path),'grep','-l','-E',expr,'--','*.c','*.cpp','*.h','*.S'],capture_output=True,text=True)
        paths=p.stdout.splitlines()
        if paths:
            report['source_mentions'][key]=paths[:100]
            emit('B36_SOURCE_MENTIONS',{'source':key,'paths':paths[:100]})
    # B35 explicitly warned about these two optional SDK include directories.
    # Archive scripts promote warnings to errors; remove only those proven absent
    # from the derivative C++ recipe, keeping the original and a recorded delta.
    recpath=obj/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    original=recpath.read_bytes()
    rec=json.loads(original.decode().strip().rstrip(','))
    args=rec['arguments']; kept=[]; removed=[]; i=0
    def missing_optional(value):
        return ('/iPhoneOS.platform/Developer/SDKs/' in value and
                value.endswith(('/usr/local/include/iBoot','/PrivateHeaders/AppleFeatures')) and
                not Path(value).exists())
    while i<len(args):
        v=args[i]
        if v in ('-I','-isystem','-iquote','-idirafter') and i+1<len(args) and missing_optional(args[i+1]):
            removed.extend(args[i:i+2]);i+=2;continue
        if v.startswith('-I') and missing_optional(v[2:]):
            removed.append(v);i+=1;continue
        kept.append(v);i+=1
    if removed:
        (logs/'IOPlatformExpert.cpo.original.json').write_bytes(original)
        rec['arguments']=kept
        recpath.write_text(json.dumps(rec)+'\n')
        report['recipe_delta']={'original_sha256':hashlib.sha256(original).hexdigest(),
                                'derived_sha256':b35.sha(recpath),'removed_missing_optional_sdk_paths':removed}
        emit('B36_RECIPE_DELTA', report['recipe_delta'])
    ready=lambda key:report['staging'].get(key,{}).get('status')=='PASS'
    def build(name,script,args=(),output=None,requires=()):
        if not all(ready(k) for k in requires):
            report['providers'][name]={'status':'HOLD','reason':'source pin unavailable'}
            return False
        rec=step(name,[sys.executable,uni/'scripts'/script,*args],uni,env,logs)
        rec['status']='PASS' if rec['rc']==0 else 'HOLD'
        if output and rec['rc']==0:
            p=uni/output
            if not p.is_file():
                rec.update(status='HOLD',reason='expected archive absent')
            else:
                arch=subprocess.check_output(['xcrun','lipo','-archs',p],text=True).strip()
                if arch!='arm64e':
                    rec.update(status='HOLD',reason='unexpected archive architecture '+arch)
                else:
                    rec.update(path=output,bytes=p.stat().st_size,sha256=b35.sha(p),arch=arch)
        report['providers'][name]=rec
        return rec['status']=='PASS'
    # Use the B30 exact gitlink pins, existing component recipes, original sources.
    for name,out in [('ArmCpu','armcpu/libArmCpu.a'),('ArmDTPlatform','armdt-platform/libArmDTPlatform.a'),('SoftwareAES','software-aes/libSoftwareAES.a')]:
        build(name,'build-arm-driver.py',[name],output='build/'+out,requires=[name])
    if build('storage-headers','prepare-storage-headers.py',requires=['IOStorageFamily']):
        build('RamBlock','build-arm-driver.py',['RamBlock'],output='build/ram-block/libRamBlock.a',requires=['RamBlock','IOStorageFamily'])
    if build('corecrypto-plain','build-corecrypto-14.py',output='build/corecrypto-2023/libcorecrypto_kernel_noasm.a',requires=['corecrypto-2023']):
        build('corecrypto-namespace','build-corecrypto-14.py',['--namespace'],output='build/corecrypto-2023/libcorecrypto_kernel_noasm-namespaced.a',requires=['corecrypto-2023'])
    build('libpthread','build-libpthread-kernel.py',output='build/libpthread-kernel/libpthread_kernel.a',requires=['libpthread'])
    # Isolated real board sources, not the broad legacy-display recipe (proprietary ABI and dummy probes).
    os.environ.update({k:env[k] for k in ('UNIXNU_XNU_ARCH','UNIXNU_IOS_VERSION','UNIXNU_XNU_TARGET','DEVELOPER_DIR') if k in env})
    helper=load_helper('b36_source_recipes',uni/'scripts/build-sheng-source-drivers.py')
    target=load_helper('b36_kernel_target',uni/'scripts/kernel_target.py')
    recpath=obj/'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    rec=json.loads(recpath.read_text().strip().rstrip(','))
    target.check_object((obj/'iokit/DEVELOPMENT/IOPlatformExpert.cpo').read_bytes(),'B35 C++ record')
    pkg=board/'board/opd2511/package'
    dest=uni/'build/b36-board-objects';dest.mkdir()
    includes=['-I',str(pkg),'-I',str(pkg/'power'),'-I',str(uni/'.cache/xnu-work/osfmk')]
    for name,source in [('board-power','power/IcelandPlatformPower.cpp'),('board-legacy-probe','IcelandLegacyDisplayProbe.cpp'),('board-storage-hooks','IcelandSourceStorage.cpp')]:
        src=pkg/source; out=dest/(src.stem+'.o')
        need(src.is_file(),'board source missing '+source)
        cmd=helper.compile_command(rec,src,out,includes,['-Wno-missing-designated-field-initializers','-Wno-unused-but-set-global'])
        r=step(name,cmd,rec['directory'],env,logs)
        r['source']=source
        r['source_sha256']=b35.sha(src)
        r['status']='PASS' if r['rc']==0 else 'HOLD'
        if r['rc']==0:
            target.check_object(out.read_bytes(),name)
            r.update(path=out.relative_to(uni).as_posix(),bytes=out.stat().st_size,sha256=b35.sha(out),arch='arm64e')
        report['providers'][name]=r
    # Archive-level external symbol evidence; never treat archive availability as ABI or final link proof.
    available={}; unresolved={}
    for name,p in report['providers'].items():
        if p['status']=='PASS' and 'path' in p:
            path=uni/p['path']
            defs=nm(path,'-U')
            imports=nm(path,'-u')-defs
            available[name]=defs; unresolved[name]=imports
            p.update(definitions=len(defs),imports=len(imports),baseline_symbol_definitions=sorted(defs&WANTED))
            emit('B36_PROVIDER_SYMBOLS',{'name':name,'arch':p['arch'],'sha256':p['sha256'],'definitions':len(defs),'imports':len(imports),'covered':sorted(defs&WANTED)})
    kernel_helper=load_helper('b36_kernel_symbols',uni/'scripts/xnu_symbols.py')
    # Resolve relative paths in the existing filelist without rewriting it.
    prev=Path.cwd();os.chdir(obj)
    try: kernel_defs=kernel_helper.kernel_names(uni)
    finally: os.chdir(prev)
    union=set().union(kernel_defs,*(d for n,d in available.items() if n!='corecrypto-plain'))
    for name,imports in unresolved.items():
        missing_imports=sorted(imports-union)
        report['providers'][name]['imports_without_compiled_definition_count']=len(missing_imports)
        report['providers'][name]['imports_without_compiled_definition_sample']=missing_imports[:40]
    owners={s:sorted(n for n,d in available.items() if s in d) for s in sorted(WANTED)}
    # Plain/namespaced crypto are alternatives; plain is an internal reference only.
    report['owners']=owners
    report['baseline_symbols_with_object_definition']=sum(bool(v) for v in owners.values())
    report['baseline_symbols_missing']=[s for s,v in owners.items() if not v]
    report['status']='B36_COMPONENT_EVIDENCE_PASS_LINK_HOLD' if available else 'B36_COMPONENT_BUILD_HOLD'
    report['notes']=['Third-party corecrypto snapshot not authenticated against Apple archive; no crypto selftests or runtime qualification.',
        'All build objects and archives internal only; no kernel link or prelink, no device or firmware.',
        'Board legacy probe and storage hooks are isolated compile targets; their dependencies, private ABI and actual root authorization are not qualified.',
        'Baseline missing names are not a complete final link dependency set.']
    (rd/'b36-result.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    emit('B36_RESULT',report)
    print(report['status'], 'physical_handoff=HOLD',flush=True)
    summary_path=os.environ.get('GITHUB_STEP_SUMMARY')
    if summary_path:
        with open(summary_path,'a') as f:
            f.write('## B36 public source component evidence\n\n')
            f.write(f"- Baseline missing symbols with a compiled definition: {report['baseline_symbols_with_object_definition']}/15\n")
            f.write('- Kernel link: HOLD; no boot image or device.\n\n')
            for k,v in report['providers'].items(): f.write(f"- {k}: {v['status']}\n")
            f.write('\n### Baseline symbol providers\n')
            for k,v in owners.items():f.write(f"- `{k}`: {', '.join(v) or 'HOLD'}\n")
    return 0 if available else 1
if __name__=='__main__':
    try: sys.exit(main())
    except Exception as e:
        print('B36_HOLD',type(e).__name__,str(e),flush=True)
        sys.exit(1)
