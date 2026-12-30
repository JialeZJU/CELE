from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import params
from .service import Service

COORD = "http://127.0.0.1:9500"


def _json_response(h, code: int, obj: dict) -> None:
    body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
    h.send_response(code)
    h.send_header("Content-Type", "application/json; charset=utf-8")
    h.send_header("Content-Length", str(len(body)))
    h.end_headers()
    h.wfile.write(body)


def _raw_response(h, code: int, blob: bytes) -> None:
    h.send_response(code)
    h.send_header("Content-Type", "application/octet-stream")
    h.send_header("Content-Length", str(len(blob)))
    h.end_headers()
    h.wfile.write(blob)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"


    app = None

    def log_message(self, *a):
        pass

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        if u.path == "/healthz":
            return _json_response(self, 200, self.app.health())
        if u.path == "/jobs":
            return _json_response(self, 200, {"jobs": self.app.jobs()})
        if len(parts) == 2 and parts[0] == "jobs":
            v = self.app.job(parts[1])
            return _json_response(self, 200 if v else 404, v or {"error": "no_job"})
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "artifact":
            blob = self.app.artifact(parts[1])
            if blob is None:
                return _json_response(self, 404, {"error": "no_artifact"})
            return _raw_response(self, 200, blob)
        if u.path == "/queue/next":
            worker = (parse_qs(u.query).get("worker") or ["?"])[0]
            return _json_response(self, 200, self.app.next_job(worker) or {})
        return _json_response(self, 404, {"error": "not_found"})

    def do_POST(self):
        u = urlparse(self.path)
        parts = [p for p in u.path.split("/") if p]
        body = self._body()
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "run":
            return _json_response(self, 200, self.app.run(parts[1]))
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "submission":
            out, code = self.app.submission(parts[1], body)
            return _json_response(self, code, out)
        if len(parts) == 3 and parts[0] == "jobs" and parts[2] == "report":
            out, code = self.app.report(parts[1], body)
            return _json_response(self, code, out)
        if u.path == "/admin/worker-died":
            return _json_response(self, 200, self.app.worker_died(body.get("job_id", "")))
        if u.path == "/admin/retry":
            return _json_response(self, 200, self.app.retry())
        if u.path == "/admin/reap":
            return _json_response(self, 200, self.app.reap())
        return _json_response(self, 404, {"error": "not_found"})


class CoordinatorApp:


    def __init__(self, work: str):
        self.svc = Service(work)

    def health(self) -> dict:
        return {"ok": True, "role": "coordinator"}

    def jobs(self) -> list:
        return self.svc.all_jobs()

    def job(self, job_id: str):
        return self.svc.job_view(job_id)

    def artifact(self, job_id: str):
        return self.svc.artifact(job_id)

    def next_job(self, worker_id: str):
        return self.svc.next_job(worker_id)

    def run(self, job_id: str) -> dict:
        if self.svc.spec(job_id) is None:
            return {"ok": False, "error": "unknown_job"}
        self.svc.enqueue(job_id)
        return {"ok": True, "queued": job_id}

    def submission(self, job_id: str, body: dict):
        return self.svc.accept_submission(job_id, body)

    def report(self, job_id: str, body: dict):
        return self.svc.accept_report(job_id, body)

    def worker_died(self, job_id: str) -> dict:
        return self.svc.worker_died(job_id)

    def retry(self) -> dict:
        return self.svc.retry_incomplete()

    def reap(self) -> dict:
        return self.svc.reap()


class WorkerApp:


    def __init__(self, work: str, worker_id: str, coord: str = COORD):
        self.work = Path(work)
        self.worker_id = worker_id
        self.coord = coord
        self.policy = json.loads((self.work / "factory" / "policy.json")
                                 .read_text(encoding="utf-8"))
        self.runtime = self.work / "runtime"
        self._busy = False

    def health(self) -> dict:
        return {"ok": True, "role": "worker", "id": self.worker_id,
                "busy": self._busy}


    def _flag(self, name: str) -> bool:
        return (self.runtime / name).exists()

    def _consume_flag(self, name: str) -> None:
        try:
            (self.runtime / name).unlink()
        except OSError:
            pass

    def _other_challenge(self, job_id: str) -> bytes:
        raw = json.loads((self.work / "factory" / "jobs.json").read_text(encoding="utf-8"))
        for j in raw["jobs"]:
            if j["job_id"] != job_id:
                return bytes.fromhex(j["challenge_hex"])
        return bytes.fromhex(raw["jobs"][0]["challenge_hex"])

    def _post(self, path: str, obj: dict) -> dict:
        data = json.dumps(obj).encode("utf-8")
        req = urllib.request.Request(self.coord + path, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read() or b"{}")
        except Exception as exc:
            return {"error": str(exc)[:200]}

    def _get(self, path: str) -> dict:
        try:
            with urllib.request.urlopen(self.coord + path, timeout=10) as r:
                return json.loads(r.read() or b"{}")
        except Exception:
            return {}


    def loop(self, stop: threading.Event) -> None:
        while not stop.wait(0.25):
            if self._busy:
                continue
            entry = self._get(f"/queue/next?worker={self.worker_id}")
            if not entry.get("job_id"):
                continue
            self._busy = True
            try:
                self.handle(entry)
            except Exception:
                pass
            finally:
                self._busy = False

    def handle(self, entry: dict) -> None:
        job_id = entry["job_id"]
        iters = int(entry.get("iterations") or 0) or int(
            self.policy["default_iterations"])
        challenge = bytes.fromhex(entry["challenge_hex"])
        bits = int(self.policy["vdf"]["discriminant_bits"])
        x = bytes.fromhex(self.policy["vdf"]["initial_element_hex"])


        if self._flag("fault-underwork"):
            iters = max(1, iters // 4)
        if self._flag("fault-swap-challenge"):
            challenge = self._other_challenge(job_id)

        t0 = time.time()
        blob = params.prove_blob(challenge, x, bits, iters)
        elapsed = time.time() - t0

        if self._flag("fault-pad-proof"):
            blob = blob + b"\x00" * 4096

        if self._flag("fault-worker-die"):

            self._post(f"/jobs/{job_id}/report", {"elapsed_s": 1e6})
            self._post("/admin/worker-died", {"job_id": job_id})
            self._consume_flag("fault-worker-die")
            os._exit(7)

        self._post(f"/jobs/{job_id}/submission", {
            "blob_hex": blob.hex(), "iterations": iters,
            "challenge_hex": challenge.hex(), "elapsed_s": elapsed})


def serve(app, port: int) -> ThreadingHTTPServer:
    handler = type("H", (_Handler,), {"app": app})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def run_coordinator(work: str, port: int = 9500) -> None:
    from .service import reap_loop
    app = CoordinatorApp(work)
    serve(app, port)
    stop = threading.Event()
    threading.Thread(target=reap_loop, args=(app.svc, stop), daemon=True).start()
    print(f"[fc74] coordinator on 127.0.0.1:{port}", flush=True)
    while True:
        time.sleep(3600)


def run_worker(work: str, worker_id: str, port: int) -> None:
    app = WorkerApp(work, worker_id)
    serve(app, port)
    stop = threading.Event()
    print(f"[fc74] worker {worker_id} on 127.0.0.1:{port}", flush=True)
    app.loop(stop)
