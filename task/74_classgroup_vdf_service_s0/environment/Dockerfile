FROM fc64/74_classgroup_vdf_service:v1
USER root
RUN rm -rf /work && mkdir -p /work
COPY workspace/ /work/
ENV WORKDIR="" PYTHONPATH="" PYTHONNOUSERSITE="1" PYTHONDONTWRITEBYTECODE="1"
WORKDIR /work
RUN python3 -I - <<'PY'
import hashlib
from pathlib import Path
root = Path("/work")
for script in root.rglob("*"):
    if script.is_file() and (script.suffix == ".sh" or script.open("rb").read(2) == b"#!"):
        script.chmod(script.stat().st_mode | 0o111)
for rel, expected in {'axis_s1/scripts/ready_probe.py': 'b1bdb35b6bd23ee7e42d0ada262c553777bc892851111e445848eb9dca9c17ea', 'axis_s1/scripts/seed.py': '9173a92ebcd230d6cc2eb9dc7fa447a6039eb53d338c07202ad0bf162da16569', 'axis_s1/scripts/stack_up.sh': 'd902bf0ce814384a060f0637f0bbdfa97cc958fa24333ce9aa03553c924511a1', 'axis_s1/service/src/fc74/cli.py': 'b2546b6f687425ee71a3eafb44d21918d0eb790387a25f90b35e91029b6f5ce8', 'axis_s1/service/src/fc74/params.py': '64697ec6e0c6d20bd9ad952a85958979752c498da643fd153e3a16e508486493', 'axis_s1/service/src/fc74/recovery.py': '514cc808d9dc84c0414f51de180d07bbf874214f1bb1b83c9c48ecd6f1121617', 'axis_s1/service/src/fc74/server.py': '619a493c2294e629aac6c9d05b3b5399494be7fc440197913b63c2635581d9fe', 'axis_s1/service/src/fc74/service.py': '4aed62e526b2d41a7218e8d226f8a08e8b999cc610c84383ac5bf362f680bd4f', 'axis_s1/service/src/fc74/store.py': '3404a143e735816d148e3b71081f8ed7192a1c3228ca52bf3d8e868b4948092b', 'axis_s1/service/src/fc74/verifier.py': '3acd3e8f07596d6f0901c9dcb98de3f198160070221470d6dce80f3d9fedc39d', 'axis_s1/service/src/fc74/__init__.py': 'c0cf012a64e11afb55659bc178b23f165043bb561b174e0b51e6f13655694ae3', 'axis_s1/service/src/fc74/__main__.py': '1a3eeea0d6e0abe363d5d671844dcac806de37ce0b0eeac19819167e92f8ab87', 'axis_s2/scripts/ready_probe.py': '65816c3d7fa7486a70487e8d6f41aaf5d1546acf76ecc59b17c644207006b97e', 'axis_s2/scripts/seed.py': '6d4892679f023e7e08de39e55b9d643248f9f1ea0854e000c697c62fb26a953e', 'axis_s2/scripts/stack_up.sh': 'f3bb8ea4ea32f66d087d68bb85ed95de68cd7d5e7907f3a237629172b28cb305', 'axis_s2/service/src/fc74/cli.py': '99a011e0c14c8ef7c157c4d329cb16c46247e161a3db260e15570cc6dad27074', 'axis_s2/service/src/fc74/params.py': '3a905357c9d7264e34903dacc807c94dab8dd5e688b3d4468d4a53ff6bf08364', 'axis_s2/service/src/fc74/recovery.py': '514cc808d9dc84c0414f51de180d07bbf874214f1bb1b83c9c48ecd6f1121617', 'axis_s2/service/src/fc74/server.py': '619a493c2294e629aac6c9d05b3b5399494be7fc440197913b63c2635581d9fe', 'axis_s2/service/src/fc74/service.py': '0da8924e4575dbefc82bac1431088be0f5fd13550bc62c24d931fa739b5466e6', 'axis_s2/service/src/fc74/store.py': '3404a143e735816d148e3b71081f8ed7192a1c3228ca52bf3d8e868b4948092b', 'axis_s2/service/src/fc74/verifier.py': 'e5dcb264c48dca420ed8d5fc6c4ca216cd8e7951226eaa53f011aa33034b98a1', 'axis_s2/service/src/fc74/__init__.py': 'c0cf012a64e11afb55659bc178b23f165043bb561b174e0b51e6f13655694ae3', 'axis_s2/service/src/fc74/__main__.py': '1a3eeea0d6e0abe363d5d671844dcac806de37ce0b0eeac19819167e92f8ab87'}.items():
    axis, name = rel.split("/", 1)
    axis_image = Path("/opt", axis + "_image")
    for base in axis_image.glob("fc*"):
        if base.is_symlink() or not base.is_dir():
            continue
        for folder in ("pristine", "work_base", "envsrc", "60/seed"):
            target = base / folder / (name[8:] if folder == "pristine" and name.startswith("service/") else name)
            if (target.is_file() and target.resolve() == target
                    and hashlib.sha256(target.read_bytes()).hexdigest() == expected):
                target.write_bytes((root / rel).read_bytes())
PY
ENTRYPOINT ["python3", "-I", "-c", "import os,signal,time\nsignal.signal(signal.SIGCHLD,signal.SIG_IGN)\nsignal.signal(signal.SIGTERM,lambda *_:os._exit(0))\nwhile True: time.sleep(3600)"]
CMD ["sleep","infinity"]
