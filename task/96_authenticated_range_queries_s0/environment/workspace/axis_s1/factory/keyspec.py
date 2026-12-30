from __future__ import annotations

K = 24
TENANT_W = 8
NUM_W = 8


def encode_key(tenant: str, ts: int, serial: int) -> bytes:
    t = str(tenant).encode("ascii")
    if len(t) > TENANT_W:
        raise ValueError(f"Tenant name exceeds {TENANT_W} bytes: {tenant!r}")
    if not (0 <= int(ts) < 1 << 64) or not (0 <= int(serial) < 1 << 64):
        raise ValueError("ts/serial must be within unsigned-64")
    return (t.ljust(TENANT_W, b"\x00")
            + int(ts).to_bytes(NUM_W, "big")
            + int(serial).to_bytes(NUM_W, "big"))


def decode_key(key: bytes) -> tuple:
    key = bytes(key)
    if len(key) != K:
        raise ValueError(f"The key must be {K} byte, resulting in {len(key)}")
    tenant = key[:TENANT_W].rstrip(b"\x00").decode("ascii", "replace")
    ts = int.from_bytes(key[TENANT_W:TENANT_W + NUM_W], "big")
    serial = int.from_bytes(key[TENANT_W + NUM_W:], "big")
    return tenant, ts, serial
