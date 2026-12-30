# ML-DSA PDA Authority and CPI Privilege Boundaries in a Solana-Style Account Model

- `axis_s1/factory/` and `axis_s2/factory/` contain the frozen world and scenarios. The world contains only public keys, account owners,
  lamports, and rent parameters. ML-DSA-65 signatures were generated and frozen during authoring.
- `axis_s*/frozen/pqc.py` provides real ML-DSA-65 primitives. Each signature verification is logged in `state/ledger.jsonl`.
- `axis_s*/service/src/pqcx/engine.py` contains the PDA, CPI, rent, and persistence logic to repair.
- `axis_s*/scripts/fcctl.py run|resume <scenario>` is the frozen driver. It writes
  `state/run/<scenario>/timeline.jsonl` and `snapshot.json`.
- The scenario list includes `goal`, `normal_single`, `neg_ctl`, `neg_*`, `recovery`, `recovery_clean`,
  `axis_focus`, and `migrate`.
- Use `bash /work/scripts/stack_up.sh s1 --reset` / `s2 --reset` to reset the corresponding axis.
- See “Shared interfaces and business rules for both axes” in the instructions for entry points and snapshot formats. See “Scenario data and processing rules” for event fields.
