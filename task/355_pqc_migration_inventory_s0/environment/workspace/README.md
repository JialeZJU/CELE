# Algorithm Dependency Graphs, Ordering, and Rollback Evidence in a PQC Migration Inventory

- `axis_s1/factory/` and `axis_s2/factory/` contain the frozen world and scenarios. The world contains only public keys and initial state.
  Signatures and ciphertexts were generated with the real `pqcrypto` library and frozen during authoring.
- `axis_s*/frozen/pqc.py` provides real PQC primitives. Signature verification and decapsulation are logged in `state/ledger.jsonl`.
- `axis_s*/service/src/pqcx/engine.py` contains the business logic to repair for the PQC migration inventory.
- `axis_s*/scripts/fcctl.py run|resume <scenario>` is the frozen driver. It writes
  `state/run/<scenario>/timeline.jsonl` and `snapshot.json`.
- Public scenarios for each business axis are in `factory/scenarios/`.
- Use `bash /work/scripts/stack_up.sh s1 --reset` / `s2 --reset` to reset the corresponding axis.
- See “Event format examples” in the instructions for event fields.
