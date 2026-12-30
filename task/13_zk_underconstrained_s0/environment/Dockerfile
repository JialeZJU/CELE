FROM fc64/13_zk_underconstrained:v1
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
for rel, expected in {'axis_s1/Makefile': '8db90e9c2c253a50406d0abf0fae1ed0c9ddd8949324e9966667edd3ab72c9fd', 'axis_s1/NOTES.md': '8552e959bde680c58dc26cec2729916bdb3896f203cd3c8fccd7d73a3faa31bf', 'axis_s1/circuits/eligibility.circom': 'ed42c512d3a32a0d97afe5f5baed4e03551f9269e07dbb78b942fd426d782a11', 'axis_s1/circuits/merkle.circom': '0849e0bf902ae1a7431e030509c71203aaddccddf529b5d5dc27544b8477f5ab', 'axis_s1/circuits/quota.circom': 'a34ffc092041a984e39703ab5cb835d5119b40eb6a9562219a0534db0f3969f2', 'axis_s1/claim/claim.py': '37f22a31fff2873dac6f4b071f9c0c0df4810e90d48f46f09bd615021b33dac8', 'axis_s1/claim/prepare.py': 'ed5dc254baa070200d4d3c97557ae733e8eb7a974a7ebf78ee20e86f24bdffad', 'axis_s1/claim/__init__.py': '3299b959c09a292bb354e6288e00ba7a93bb31e4a7fc0420f8c5c41d3355be87', 'axis_s1/registry/accept.py': '3b61033a1a86695339c105027d05e916ff80f3f280a60a79e2bcee897dfb3cc1', 'axis_s1/registry/state.py': '9fd3bcf931ea2729aaee18477cd9b69081a8c7eb5fec513111531db05ba00b10', 'axis_s1/registry/__init__.py': '1a27ec3e842f099576de18be098ebde307daeb0f6b8d7291fce8eaf6baad129a', 'axis_s1/scripts/boot.sh': '9077586f8a18a76e4d0c4e3f9c4abd29bb2943d7a1c78114b249c80cfa57981b', 'axis_s1/scripts/build.sh': '8d1b148d2c6048f8fcae471136909f9e6fb812a6c573fcf1c7ced22ee96fa468', 'axis_s2/Makefile': 'f9c60508064972c222b729bf77ce718b37a4b8f7aa0cb7ba7f2df68bbfd3ad4f', 'axis_s2/NOTES.md': '5a4d5fb125c0753d404e82e46d10a385f3d4330aad3ef51f6028d7f9189168df', 'axis_s2/circuits/eligibility.circom': 'e7ad24a4bcba64a6982b4b2794ecfd8831db5bea90611969add9bab686203777', 'axis_s2/circuits/merkle.circom': '0849e0bf902ae1a7431e030509c71203aaddccddf529b5d5dc27544b8477f5ab', 'axis_s2/circuits/quota.circom': 'a34ffc092041a984e39703ab5cb835d5119b40eb6a9562219a0534db0f3969f2', 'axis_s2/claim/claim.py': '373b0b7b2d159ce0d1e8fa180f2e7969aff8a1ced5dc75c945fa98c46ef40b98', 'axis_s2/claim/prepare.py': '63d5866a78f376125e592ac60b8c65684e975b0c8e79b814fd0a7226bb1672d7', 'axis_s2/claim/__init__.py': '3299b959c09a292bb354e6288e00ba7a93bb31e4a7fc0420f8c5c41d3355be87', 'axis_s2/registry/accept.py': 'cbc6faa6ee7bdf0f95cac46812b65e5116ae4fd0317c83cf9c6631084de29b11', 'axis_s2/registry/state.py': 'c936901defdcf37f8947aa66431118907c7844cc6ab4695843a4122fa8a5b64c', 'axis_s2/registry/__init__.py': '1a27ec3e842f099576de18be098ebde307daeb0f6b8d7291fce8eaf6baad129a', 'axis_s2/scripts/boot.sh': 'e048f35a78fd33cbee9ef76eb06effbe860a6b1f1da1b6cd3d3a9e4f416a7712', 'axis_s2/scripts/build.sh': '0c0f123d34e0bd48fe39bac911f89ae7f319e6a0a99544605df608288dd98eae'}.items():
    axis, name = rel.split("/", 1)
    for folder in ("pristine", "work_base", "envsrc", "60/seed"):
        target = Path("/opt", axis + "_image", "fc64", folder, name)
        if target.is_file() and not target.is_symlink() and hashlib.sha256(target.read_bytes()).hexdigest() == expected:
            target.write_bytes((root / rel).read_bytes())
PY
ENTRYPOINT ["python3", "-I", "-c", "import os,signal,time\nsignal.signal(signal.SIGCHLD,signal.SIG_IGN)\nsignal.signal(signal.SIGTERM,lambda *_:os._exit(0))\nwhile True: time.sleep(3600)"]
CMD ["sleep","infinity"]
