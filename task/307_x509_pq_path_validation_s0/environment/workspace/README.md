# X.509 PQ Certificate Path Validation, Name Constraints, Path Length, and Certificate Policies

- `axis_s1/factory/` and `axis_s2/factory/` contain the frozen world and scenarios. The world contains only public keys and initial state.
  Signatures and ciphertexts were generated with the real `pqcrypto` library and frozen during authoring.
- `axis_s*/frozen/pqc.py` provides real ML-DSA-65 / ML-KEM-768 / SLH-DSA primitives. Signature verification and decapsulation
  are logged in `state/ledger.jsonl`.
- `axis_s*/service/src/pqcx/engine.py`: the business layer you are fixing (X.509 PQ certificate path validation).
- `axis_s*/scripts/fcctl.py run|resume <scenario>` is the frozen driver. It writes
  `state/run/<scenario>/timeline.jsonl` and `snapshot.json`.
- The scenario list includes `goal`, `normal_*`, `neg_ctl`, `neg_*`, `recovery`, `recovery_clean`,
  `axis_focus`、`migrate`。
- Use `bash /work/scripts/stack_up.sh s1 --reset` / `s2 --reset` to reset the corresponding axis.
- See “Shared interfaces and business rules for both axes” in the instructions for entry points and snapshot formats. See “Scenario data and processing rules” for event fields.
