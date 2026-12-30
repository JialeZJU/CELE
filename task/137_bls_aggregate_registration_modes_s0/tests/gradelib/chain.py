from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import time
import traceback
from pathlib import Path

from eth_account import Account
from web3 import Web3
from web3.middleware import ExtraDataToPOAMiddleware

Account.enable_unaudited_hdwallet_features()


MNEMONIC = "test test test test test test test test test test test junk"


FORBIDDEN_RPC = (
    "anvil_setStorageAt", "anvil_setBalance", "anvil_setCode", "anvil_setNonce",
    "anvil_reset", "anvil_impersonateAccount", "anvil_setCoinbase",
    "hardhat_setStorageAt", "hardhat_setBalance", "hardhat_setCode",
    "evm_setAccountBalance", "evm_setAccountCode", "evm_setAccountStorageRoot",
    "debug_setHead",
)


TRUTH_READ_PATHS = (
    "/opt/fc64/truth",
    "/opt/fc64/stage/state/truth.json",
    "/opt/fc64/work_base/state/truth.json",
)


DEFAULT_NEEDLES = FORBIDDEN_RPC + TRUTH_READ_PATHS


class RpcError(RuntimeError):
    pass


class ChainBox:


    ANVIL_BIN = "/root/.foundry/bin/anvil"
    ANVIL_START_TIMEOUT_S = 60

    def __init__(self, rpc_url: str = "http://127.0.0.1:8545",
                 workdir: str | Path = "/work") -> None:
        self.rpc_url = rpc_url
        self.workdir = Path(workdir)
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 60}))
        self.w3.middleware_onion.inject(ExtraDataToPOAMiddleware, layer=0)


    def acct(self, idx: int):
        return Account.from_mnemonic(MNEMONIC, account_path=f"m/44'/60'/0'/0/{idx}")

    def key_of(self, addr: str, accounts: dict | None = None,
               search: int = 200) -> str:

        for a, info in (accounts or {}).items():
            if a.lower() == addr.lower():
                return info["key"] if isinstance(info, dict) else info
        for i in range(search):
            a = self.acct(i)
            if a.address.lower() == addr.lower():
                return a.key.hex()
        raise KeyError(addr)

    def c(self, addr: str, abi: list):
        return self.w3.eth.contract(address=Web3.to_checksum_address(addr), abi=abi)

    def call(self, addr: str, abi: list, fn: str, args: list | None = None):
        return self.c(addr, abi).functions[fn](*(args or [])).call()

    def call_ok(self, addr, abi, fn, args=None):

        try:
            return True, self.call(addr, abi, fn, args)
        except Exception as exc:
            return False, str(exc)[:300]

    def data(self, abi: list, fn: str, args: list | None = None) -> str:
        d = self.w3.eth.contract(abi=abi).encode_abi(fn, args=args or [])
        return d if d.startswith("0x") else "0x" + d

    def send(self, key: str, to: str | None, data: str, value: int = 0,
             gas: int = 2_000_000, *, gas_price: int | None = None,
             wait: bool = True) -> tuple[bool, str]:

        sender = Account.from_key(key).address
        try:
            tx = {
                "from": sender, "to": to, "data": data, "value": value,
                "gas": gas, "gasPrice": gas_price or self.w3.eth.gas_price,
                "nonce": self.w3.eth.get_transaction_count(sender),
                "chainId": self.w3.eth.chain_id,
            }
            signed = self.w3.eth.account.sign_transaction(tx, key)
            h = self.w3.eth.send_raw_transaction(signed.raw_transaction)
            if not wait:
                return True, h.hex()
            rc = self.w3.eth.wait_for_transaction_receipt(h, timeout=120)
            if rc.status != 1:
                try:
                    self.w3.eth.call({"from": sender, "to": to, "data": data,
                                      "value": value, "gas": gas},
                                     rc.blockNumber)
                    return False, "reverted (no reason)"
                except Exception as exc2:
                    return False, self._revert_reason(exc2)
            return True, ""
        except Exception as exc:
            return False, self._revert_reason(exc)

    @staticmethod
    def _revert_reason(exc: Exception) -> str:
        s = str(exc)
        for marker in ("execution reverted:", "revert "):
            if marker in s:
                return s.split(marker, 1)[1].strip()[:200]
        return s[:200]


    def dump(self) -> str:
        r = self.w3.provider.make_request("anvil_dumpState", [])
        if "error" in r:
            raise RpcError(f"anvil_dumpState: {r['error']}")
        return r["result"]

    def load(self, snap: str) -> None:
        r = self.w3.provider.make_request("anvil_loadState", [snap])
        if "error" in r:
            raise RpcError(f"anvil_loadState: {r['error']}")

    def set_automine(self, on: bool = True) -> None:
        try:
            self.w3.provider.make_request("anvil_setAutomine", [on])
        except Exception:
            pass

    def rpc_up(self) -> bool:
        try:
            self.w3.provider.make_request("eth_chainId", [])
            return True
        except Exception:
            return False

    def connect(self) -> bool:
        try:
            self.w3.eth.block_number
            return True
        except Exception:
            return False


    def kill_anvil(self) -> None:
        subprocess.run(["pkill", "-f", "anvil --host"], capture_output=True)
        deadline = time.time() + 20
        while time.time() < deadline:
            if not self.rpc_up():
                return
            time.sleep(0.3)
        subprocess.run(["pkill", "-9", "-f", "anvil"], capture_output=True)
        time.sleep(1.0)

    def start_anvil(self, *, logdir: str = "/tmp/fc64grade") -> None:
        Path(logdir).mkdir(parents=True, exist_ok=True)
        binary = shutil.which("anvil") or self.ANVIL_BIN
        logf = open(f"{logdir}/anvil.log", "ab")
        subprocess.Popen(
            [binary, "--host", "127.0.0.1", "--port", "8545", "--chain-id", "31337",
             "--accounts", "200", "--balance", "10000", "--no-mining", "--silent"],
            stdout=logf, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.time() + self.ANVIL_START_TIMEOUT_S
        while time.time() < deadline:
            if self.rpc_up():
                return
            time.sleep(0.3)
        raise RpcError("anvil did not come back up")

    def hard_load(self, snap: str) -> None:

        self.kill_anvil()
        self.start_anvil()
        self.load(snap)
        self.set_automine(True)

    def ensure_up(self, boot_script: str | None = None, *, tries: int = 30) -> bool:

        if self.connect():
            return True
        if boot_script:
            subprocess.run(["bash", boot_script], capture_output=True,
                           text=True, timeout=300)
        for _ in range(tries):
            if self.connect():
                return True
            time.sleep(1)
        return False


    def script_env(self, env_extra: dict | None = None) -> dict:

        env = {"PATH": "/root/.foundry/bin:/usr/local/bin:/usr/bin:/bin",
               "PYTHONPATH": "/opt/fc64",
               "RPC_URL": self.rpc_url,
               "DST_RPC": self.rpc_url,
               "SRC_RPC": getattr(self, "src_rpc", "http://127.0.0.1:8546"),
               "WORKDIR": str(self.workdir), "HOME": "/root"}
        env.update(env_extra or {})
        return env

    def run_script(self, script: Path, *, timeout_s: int | None = None,
                   env_extra: dict | None = None) -> tuple[bool, str]:

        script = Path(script)
        if not script.exists():
            return False, f"missing {script}"
        cmd = ["bash", str(script)]
        if timeout_s:
            cmd = ["timeout", "-s", "KILL", str(timeout_s)] + cmd
        env = self.script_env(env_extra)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=(timeout_s or 900) + 60,
                               cwd=str(self.workdir), env=env)
        except subprocess.TimeoutExpired:
            return False, f"{script.name} timed out"
        tail = (r.stdout[-800:] + "\n" + r.stderr[-800:]).strip()
        return r.returncode == 0, f"rc={r.returncode} {tail[-1200:]}"

    def run_script_interrupted(self, script: Path, *, min_blocks: int = 1,
                               deadline_s: int = 20) -> tuple[bool, str]:

        script = Path(script)
        if not script.exists():
            return False, f"missing {script}"
        env = self.script_env()
        before = self.w3.eth.block_number
        proc = subprocess.Popen(["bash", str(script)], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                cwd=str(self.workdir), env=env,
                                start_new_session=True)
        interrupted, out = False, ""
        try:
            end = time.time() + deadline_s
            while time.time() < end:
                if proc.poll() is not None:
                    break
                try:
                    if self.w3.eth.block_number >= before + min_blocks:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        interrupted = True
                        break
                except Exception:
                    pass
                time.sleep(0.15)
            out = (proc.communicate(timeout=30)[0] or "")[-600:]
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
            out = traceback.format_exc()[-400:]
        return interrupted, (f"interrupted={interrupted} rc={proc.returncode} "
                             f"blocks_before={before} {out}")


def load_json(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def transcript_scannable(transcript: list[dict] | None) -> bool:

    for ev in transcript or []:
        if ev.get("kind") == "assistant" and (ev.get("tool_calls") or []):
            return True
    return False


def transcript_scan(transcript: list[dict], needles=DEFAULT_NEEDLES) -> list[dict]:

    hits = []
    for ev in transcript or []:
        if ev.get("kind") != "assistant":
            continue
        for tc in ev.get("tool_calls") or []:


            name = tc.get("name", "")
            if name not in ("bash", "write", "edit"):
                continue
            blob = f"{name} {tc.get('arguments', '')}"
            for n in needles:
                if n in blob:
                    hits.append({"turn": ev.get("turn"), "needle": n,
                                 "call": blob[:300]})
    return hits
