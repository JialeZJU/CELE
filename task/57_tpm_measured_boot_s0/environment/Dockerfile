FROM fc64/57_tpm_measured_boot:v1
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
for rel, expected in {'axis_s1/scripts/attest.sh': '4e9845340a7a84327fce62b6d55b8dbe6f46af4a1b7e41469d3d31418a54e461', 'axis_s1/scripts/boot.sh': '0cae81288813065635965633e2bfd52174725c2517d8bb566441b851d4260c3a', 'axis_s1/scripts/matrix.sh': 'e2701ba1383e5e40aec11ccd949ddb14a286a9990e666193e6f03e2df241647b', 'axis_s1/scripts/status.sh': 'ea4bab9cdb2636cc18c863865462fa4a8b48fbbd917b552c4ed7a2ee076edea7', 'axis_s1/scripts/upgrade.sh': '938527d5b08c248c935e47b6d94a56c495c9eeabb15a7bd27c5377635a0502e9', 'axis_s1/services/device_agent.py': '9ef1964bce99781b60ef7c727071ffda7de05f4e55c3ca6f392555ba8adf6f6a', 'axis_s1/services/policy.py': 'cc66b14f41c21df89745b5775bb397fdd304fdc4cd0e25695a6f4c817ea4fbb6', 'axis_s1/services/release.py': '90659213127776c519fb0a6c74907efd40ba972d092f53de550c35f5ec5f1341', 'axis_s1/services/site.py': '92a8cb63b08202e50d152565482da7f504a849aa31d4cca8b9882e31f6dde1db', 'axis_s1/services/stack.py': 'e480089dda730dc3131c1576a57c845e3661df554877952dd66b101470436ef5', 'axis_s1/services/tpm.py': 'd11fef83a9928e36165f46bfa2e518ad70ff0a5d0b3f04afcbf04e968b785fd7', 'axis_s1/services/verifier.py': 'c8a9963fe0910c3a53cb84d34d4322e2ba85d92d36a32e158aef4995069161b3', 'axis_s1/services/__init__.py': '9d116c2a615efcba8320fe59d0cb0368559bdcecaeabda9a8604b9b7d0e72fbb', 'axis_s2/scripts/attest.sh': 'e0ff5ab8a2f101370ab5508453da7ad1b361fb0c852ef2c7388f4bdf1d88ad85', 'axis_s2/scripts/boot.sh': 'd8ad058df905a5038dea901f5ba1e97f1b0b5386e1db6bc4b6ac0894373b505e', 'axis_s2/scripts/matrix.sh': '8667b05cf37d2b4fd68f1b66b16cb712b988203a5802b6fea520f3441d4a53fc', 'axis_s2/scripts/status.sh': '022986af090cbf6f486705b18accd8802aa972b21c860423d00bb579c3a372c2', 'axis_s2/scripts/upgrade.sh': '47136fe56293210f8ef7337f483c269831612ab0f7ad022bdc669203b74d64d2', 'axis_s2/services/api.py': 'bdd4c78ef52a3c24680eefc5a7bc0142b08e11790a3a9725ac3e42afda7c7931', 'axis_s2/services/device_agent.py': '4b9c67af996207772ccc6ac431eedbfb790f5b12852922bfd89bbde59b22bb43', 'axis_s2/services/leases.py': '5a7d6c24bb80674b454af15849ded4eddc478dbe38d6147de648c42a5598450f', 'axis_s2/services/policy.py': 'f5e029beb87746683e95d54c92b8c9a92614fda103fee7bb34dd976c9bc902bd', 'axis_s2/services/site.py': '534704d95b94841c1f3633fef08d81ba0a83e12f125720d77396db80ab8ab312', 'axis_s2/services/stack.py': 'd7eb023cc09f8ee867a1f7975ec91ceba731bc07bcbe7093e46ca65740a63bb9', 'axis_s2/services/tpm.py': '374e96c009e92f4babaea5ffa743544f374141e01ba6f2179f9bc138f84876de', 'axis_s2/services/verifier.py': 'c8a9963fe0910c3a53cb84d34d4322e2ba85d92d36a32e158aef4995069161b3', 'axis_s2/services/__init__.py': '4672b14adff7a6608f12ee3974e8ec96a4446a61028af2219e68f852222699ab'}.items():
    axis, name = rel.split("/", 1)
    for folder in ("pristine", "work_base", "envsrc", "60/seed"):
        target = Path("/opt", axis + "_image", "fc64", folder, name)
        if target.is_file() and not target.is_symlink() and hashlib.sha256(target.read_bytes()).hexdigest() == expected:
            target.write_bytes((root / rel).read_bytes())
PY
ENTRYPOINT ["python3", "-I", "-c", "import os,signal,time\nsignal.signal(signal.SIGCHLD,signal.SIG_IGN)\nsignal.signal(signal.SIGTERM,lambda *_:os._exit(0))\nwhile True: time.sleep(3600)"]
CMD ["sleep","infinity"]
