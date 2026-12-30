FROM fc64/340_reproducible_build_pq_attestation:v2
USER root
RUN rm -rf /work && mkdir -p /work
COPY workspace/ /work/
ENV WORKDIR="" PYTHONPATH="" PYTHONNOUSERSITE="1" PYTHONDONTWRITEBYTECODE="1"
WORKDIR /work
COPY materials.json /opt/harbor-materials.json
RUN python3 -I - <<'PY'
import hashlib, json, shutil
from pathlib import Path
root=Path('/work')
cfg=json.loads(Path('/opt/harbor-materials.json').read_text())
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
for file,(rel,expect) in cfg['supply'].items():
    src=Path(file)
    dest=root/rel
    assert src.is_file() and digest(src)==expect,file
    dest.parent.mkdir(exist_ok=True,parents=True)
    shutil.copy2(src,dest)
for file,(rel,original,desired) in cfg['reset'].items():
    x=Path(file)
    assert x.is_file() and digest(x) in (original,desired),file
    assert digest(root/rel)==desired,rel
    x.write_bytes((root/rel).read_bytes())
for f in root.rglob('*'):
    if f.is_file() and (f.suffix=='.sh' or f.open('rb').read(2)==b'#!'):
        f.chmod(f.stat().st_mode | 0o111)
Path('/opt/harbor-materials.json').unlink()
PY
ENTRYPOINT ["python3", "-I", "-c", "import os,signal,time\nsignal.signal(signal.SIGCHLD,signal.SIG_IGN)\nsignal.signal(signal.SIGTERM,lambda *_:os._exit(0))\nwhile True: time.sleep(3600)"]
CMD ["sleep","infinity"]
