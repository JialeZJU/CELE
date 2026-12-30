# Environment

- `axis_s1/factory/`, `axis_s2/factory/`: frozen world and scenarios.
  `world.json` contains public keys, realm/epoch, clock and parameters only;
  every signature, key binding, proof and checkpoint is generated at authoring
  time with real `pqcrypto` bytes.
- `axis_s*/frozen/pqc.py`: real ML-DSA-65 / ML-KEM-768 primitives; each
  verification is appended to `state/ledger.jsonl`.
- `axis_s*/service/src/pqcx/engine.py`: the mutable business layer to repair.
- `axis_s*/scripts/fcctl.py run|resume <scenario>`: frozen driver; reads
  `factory/`, writes `state/run/<scenario>/timeline.jsonl` and `snapshot.json`.
- Public scenario files are in `factory/scenarios/` under each axis. The driver resumes interrupted runs with `resume`.
- `joint/`: frozen cutover contract, replay/cohort probes, participant rollout
  engine and `scripts/replay.sh`.
