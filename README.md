# Cryptographic Engineering Last Exam (CELE)

*Benchmarking Cryptographic Reasoning and Agentic Execution in Foundation Models*
<!-- [Paper](PAPER_URL) ·  -->
[Project Page](https://cele.pqc.ac.cn/) · [Public Tasks on HuggingFace](https://huggingface.co/datasets/JialeZJU/CELE) · [Technical Report](https://arxiv.org/abs/2612.49781)

---
[Results](#results) · [Grading](#how-grading-works) · [Run locally](#run-a-local-evaluation)

CELE evaluates whether coding agents can modify existing cryptographic systems and deliver working, verifiable releases. In a TLS migration, for example, an agent must enable hybrid key exchange on sensitive endpoints, preserve service for older clients, and restore connectivity after an interruption.

The full benchmark contains **135 tasks** across six infrastructure domains. It covers system auditing and hardening (27 tasks), secure integration and lifecycle operations (61), and post-quantum migration (47). Across these families, 65 tasks use classical cryptography and 70 use post-quantum or hybrid schemes.

## Public tasks and evaluation access

We have published **about 20 tasks** and their **grading criteria** in this repository for development and local testing. The remaining tasks will stay private to limit evaluation leakage.

To discuss evaluating a model or agent on the remaining tasks, email [xiaogangxu00@gmail.com](mailto:cuijiale2004@gmail.com). We will update the public tasks and documentation periodically in response to community feedback.

## Results

The following results come from Table 2 of the CELE technical report and cover the **full 135-task benchmark**. **Pass@1** measures how often an agent solves a complete task on its first attempt. The last three columns show checkpoint pass rates for the two application subtasks (**S1** and **S2**) and the joint release (**Joint**).

| Model | Harness | Pass@1 | S1 | S2 | Joint |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Gemini 4 Neon | Antigravity 1.6.4 | **11.85%** | 73.32% | **72.26%** | **96.08%** |
| Qwen4-Max | Claude Code 2.1.355 | 10.37% | **73.53%** | 71.89% | 93.72% |
| Claude Opus 5.5 | Claude Code 2.1.355 | 8.89% | 67.81% | 66.97% | 94.70% |
| Hy4 | Claude Code 2.1.355 | 8.89% | 71.07% | 71.10% | 92.59% |
| DeepSeek-V4.1-Flash-1214 | Claude Code 2.1.355 | 8.15% | 66.03% | 64.12% | 92.06% |
| Kimi-K3.1-Pro | Claude Code 2.1.355 | 7.41% | 68.30% | 67.94% | 87.22% |
| GPT-6.3 Astra | Codex 0.180.0 | 7.41% | 71.31% | 70.01% | 92.06% |
| GLM-5.4 | Claude Code 2.1.355 | 4.44% | 69.62% | 68.64% | 87.19% |
| MiniMax-M4 | Claude Code 2.1.355 | 2.96% | 67.57% | 66.06% | 85.55% |

Gemini passed every Joint checkpoint on 115 tasks. On 99 of those tasks, at least one application checkpoint failed. That left **16 complete tasks solved out of 135**.

## How grading works

Each task gives the agent one session and three workspaces. **S1** and **S2** test complementary parts of the same application in `/work/axis_s1` and `/work/axis_s2`. **Joint** tests whether the two submissions can be released together through `/work/joint`. Each subtask has its own checks, so Joint can pass even when an application check fails.

Harbor restores the submission in a separate verification environment. The verifier replays the implementation and checks observable behavior, persistent state, and release records. For example, when a client retries a payment, the verifier checks that the service returns the original receipt and that the ledger shows only one charge.

| Checkpoint category | Examples |
| :--- | :--- |
| Cryptographic mechanisms and application functionality | Signature verification, key management, certificate paths, privacy budgets |
| Error handling and state management | Invalid inputs, duplicate requests, concurrent updates, recovery after interruption |
| Engineering deliverables and joint release | Replay scripts, artifact consistency, log integrity, recomputed digests, commit receipts |

A checkpoint receives **PASS** when all its requirements are met, **FAIL** when any requirement is demonstrably unmet, or **UNKNOWN** when evidence is insufficient and no failure has been established.

**A task earns 1 point only if it meets the outcome and integrity requirements and every checkpoint in S1, S2, and Joint passes.** A single FAIL or UNKNOWN makes the task score 0. There is no partial credit.

- **Pass@1** is the number of tasks passed on the first attempt divided by the number of officially graded tasks. Each task has equal weight.
- **Checkpoint pass rate** is the number of PASS verdicts divided by all checkpoints in the corresponding subtask, including FAIL and UNKNOWN.
- **Grading coverage** is the fraction of attempted runs that receive a valid verdict. An agent execution failure with a valid failing verdict counts as 0. Report runs left ungraded by platform or verifier errors separately.

![pic2](assets/ckpt01.png)

#### Cryptographic Mechanisms and Application Functionality.
Models frequently satisfy standard execution paths on routine inputs, yet struggle to maintain multi-party cryptographic consistency and enforce security policies under boundary trust conditions. The explicit failure rate in this category ranges from 19.71\% to 25.92\%, and models with identical aggregate failure counts often lose points at different verification stages. For instance, DeepSeek and MiniMax each recorded 317 failures, of which 242 overlapped. In the threshold signature task, DeepSeek passed the group public key consistency check, whereas its generated signature failed independent verification; conversely, MiniMax produced a valid signature, but all three signers reported empty group public key fields, making cross-party key consistency unverifiable. This divergence appears in both S1 and S2. Similarly, in hybrid certificate chain validation (Task~359), eight models produced the expected results on routine S2 samples, yet all nine models, exemplified by GLM, failed specialized checks targeting algorithm downgrade and trust-policy enforcement. Validating only routine certificates therefore obscures whether an implementation continues to enforce security policies once trust conditions shift.

#### Error Handling and State Management.
Durable state persistence and post-interruption recovery constitute the primary bottleneck across all evaluated models, exposing a sharp divide between in-memory coordination and crash recovery. This category exhibits the highest failure rate (29.72\% to 40.30\%), accounting for 34.5\% of planned checkpoints but 54.1\% of all explicit failure records. Across the 68 tasks that jointly evaluate concurrent submission and interruption recovery, 229 submissions failed to preserve exactly-once transaction semantics after recovery, even though 218 of them (95.2\%) passed the concurrency check on the same task. While in-memory concurrency control suffices to coordinate simultaneous live requests, recovering cleanly from a restart requires persisted state records to determine which operations have already taken effect. In Task 049, Kimi's TLS hybrid key-exchange migration script reported success after a restart and all three target ports resumed listening, yet the ledger service failed to respond to TLS handshake requests---a liveness failure that superficial process- or port-level checks would miss.


#### Engineering Deliverables and Joint Release.
Although this category shows the lowest overall failure rate (7.22\% to 12.21\%), failures are heavily concentrated in the final verification of end-to-end delivery artifacts. Complete delivery-report verification represents only 5.7\% of checkpoints in this category, yet accounts for 54.8\% of its explicit failure records; notably, 67 submissions passed every other check and lost points solely at this stage. In the ML-DSA-based Solana account authorization task, independent replay of GPT's submission reproduced the expected business state, but both rounds of joint release omitted required runtime observation records, preventing one-to-one matching between submission receipts and actual deliverables. Cryptographic engineering delivery must therefore establish not only reproducible functional outcomes, but also verifiable provenance linking the audited implementation to the released artifacts.

![pic3](assets/ckpt02.png)

## Run a local evaluation

Use Bash, Python 3.12, Docker with Compose v2, and a Harbor task bundle with runnable tests. Each task directory should contain `task.toml`, `instruction.md`, `environment/`, and `tests/`. Make sure Docker can access the `base_image` listed under `[metadata]` in each task's `task.toml`.

### 1. Install Harbor and check task discovery

Set `TASKS` to the directory containing the public task folders. The dry run validates the configuration and task metadata without calling a model or starting trials.

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install "harbor==0.30.0"

TASKS=./public_tasks  # Adjust to the location of the extracted tasks.
harbor run --path "$TASKS" --agent nop --dry-run
```

### 2. Run an agent

Task containers restrict network access. For a remote model, configure provider credentials on the host and choose a Harbor agent that makes API calls from the host. The example below runs one task at a time. To evaluate a single task, set `TASKS` to its directory.

```bash
read -rp "Harbor agent (name or module.path:ClassName) " AGENT
read -rp "Model ID (provider/model) " MODEL
harbor run --path "$TASKS" --agent "$AGENT" --model "$MODEL" \
  --env docker --n-concurrent 1 --jobs-dir ./jobs
```

To grade an existing solution, copy one task to `./task-copy` and place your own `solve.sh` and supporting files in `./task-copy/solution/`. The script must apply your changes to `/work` inside the container.

```bash
harbor run --path ./task-copy --agent oracle --env docker --jobs-dir ./jobs
```

### 3. Inspect the results

Under `./jobs/`, open the trial directory for each task. The file `verifier/reward.json` contains the binary `task_pass_rate`, and `verifier/stages.json` lists individual checkpoint verdicts.

Report the public split separately from the full benchmark. Include the task version, model, agent framework, number of tasks passed, number graded, and any ungraded runs.
