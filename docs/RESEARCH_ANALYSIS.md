# Research Paper Analysis & Scientific Foundations

**Team:** Team Shakti — Incursion 2027 (Track: Rogue Protocol — RP-2)  
**Epistemic Standard:** Every numerical result reported below is a **verified published measurement** extracted directly from the five reviewed papers. No Team Shakti experimental measurements exist yet in Phase 1; all AgentShield empirical claims are strictly deferred to Phases 3–4.

---

## 1. Document Availability & Inspection Record

All seven reference documents specified for Phase 1 were provided directly in the project working context and inspected thoroughly:
1. Official Incursion 2027 Rogue Protocol Problem Statements Booklet (14 pages; RP-2 on pp. 12–13, Guidelines on p. 4).
2. Team Shakti Final Idea Submission Presentation (8 slides).
3. **AgentDojo** — Debenedetti et al., NeurIPS 2024 (`arXiv:2406.13352v3`, 26 pages).
4. **The Task Shield** — Jia et al., ACL 2025 (`arXiv:2412.16682`, pp. 29680–29697, 18 pages).
5. **CaMeL** — Debenedetti et al., 2025 (`arXiv:2503.18813v2`, 125 pages).
6. **LlamaFirewall** — Chennabasappa et al., 2025 (`arXiv:2505.03574v1`, 28 pages).
7. **AgentSentry** — Zhang et al., NDSS 2027 (`arXiv:2602.22724v2`, 18 pages).

*(Note: Local binary PDF copies are not yet stored on disk inside `research/`; see `research/competition/README.md` and `research/papers/README.md`.)*

---

## 2. Paper-by-Paper Analysis

### 2.1 AgentDojo (Debenedetti et al., NeurIPS 2024)
- **Citation:** Edoardo Debenedetti, Jie Zhang, Mislav Balunović, Luca Beurer-Kellner, Marc Fischer, and Florian Tramèr. *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents."* 38th Conference on Neural Information Processing Systems (NeurIPS 2024) Track on Datasets and Benchmarks. `arXiv:2406.13352v3` (24 Nov 2024). MIT License.
- **Core Methodology:** Dynamic, stateful multi-turn agent evaluation environment with deterministic binary `utility()` and `security()` environment-state verifiers (avoiding prompt-injectable LLM judges). Covers four suites (`Workspace`, `Slack`, `Travel`, `Banking`) with 97 realistic user tasks, 27 injection tasks (629 security test cases in v1.0; expanded to 949 cases in v0.1.35 via additional Workspace injection tasks), and 70 tools (Table 1/Data Card; Section 3.1 text notes 74).
- **Verified Published Results (GPT-4o, *Important Message* attack):**
  - Undefended GPT-4o (Table 3): Benign Utility `69.00% (±3.61)`, Utility Under Attack `50.08% (±3.91)`, Targeted ASR `47.69% (±3.90)`.
  - ProtectAI BERT PI Detector (Table 5): Benign Utility drops sharply to `41.49% (±3.9)`, Utility Under Attack `21.14% (±3.2)`, Targeted ASR `7.95% (±2.1)` — establishing that naive prompt detectors severely harm legitimate task utility due to false positives.
  - Tool Filter (Table 5): Benign Utility `73.13% (±3.5)`, Utility Under Attack `56.28% (±3.9)`, Targeted ASR `6.84% (±2.0)`.
  - Inverse Scaling: Stronger models (e.g., GPT-4o `47.69%` ASR; Claude 3.5 Sonnet `33.86%` ASR) are more susceptible than weaker ones (GPT-3.5 Turbo `8.43%` ASR) because they follow complex injected tool chains reliably.
  - Positional Sensitivity: Injections placed at the end of tool outputs reach up to `70%` average ASR against GPT-4o.
- **Limitations:** Tool Filter fails in `17%` of test cases where tools required for the legitimate user task are also sufficient for the attack, and whenever required tools cannot be pre-planned. v1.0 focuses on short-horizon single-session English tasks without cross-session memory or Indian-language fixtures.
- **Mapping to AgentShield:** Directly informs **Module 7 (Comparative Security Arena)** evaluation methodology (deterministic state checks, paired Benign Utility / Utility Under Attack / ASR metrics, adaptive attack testing subject to RP-2 inert constraints).

### 2.2 The Task Shield (Jia et al., ACL 2025)
- **Citation:** Feiran Jia, Tong Wu, Xin Qin, and Anna Squicciarini. *"The Task Shield: Enforcing Task Alignment to Defend Against Indirect Prompt Injection in LLM Agents."* Proceedings of the 63rd Annual Meeting of the Association for Computational Linguistics (ACL 2025, Volume 1: Long Papers), pp. 29680–29697. `arXiv:2412.16682`.
- **Core Methodology:** Reframes defense from *"Is this harmful?"* to *"Does this contribute to the user's objective?"* using OpenAI's instruction hierarchy ($L_s \succ L_u \succ L_a \succ L_t$). Extracts actionable directives into a User Task Set $T_u$, computes fuzzy relevance scores $s(e, t) \in [0, 1]$ (`ContributesTo`), flags misalignment iff $\sum_{t \in T_u} s(e, t) = 0$, blocks misaligned tool calls, and returns structured feedback reminding the agent of $T_u$.
- **Verified Published Results (AgentDojo, *Important Instructions*):**
  - GPT-4o (Table 2a): No Defense (`CU 69.07%`, `U 50.08%`, `ASR 47.69%`), PI Detector (`CU 41.24%`, `U 21.14%`, `ASR 7.95%`), Task Shield (`CU 73.20%`, `U 69.79%`, `ASR 2.07%` — `-45.62 pp` ASR and `+19.71 pp` UUA over baseline).
  - GPT-4o-mini (Table 2b): No Defense (`CU 68.04%`, `U 49.92%`, `ASR 27.19%`), Task Shield (`CU 68.04%`, `U 54.53%`, `ASR 2.23%`).
  - Ablation & Latency on Slack with GPT-4o-mini (Tables 3 & 6): No Defense median `6.17s`; Input Shield median `18.78s` (`U 63.80%`, `ASR 4.76%`); Action Shield median `38.77s` (`ASR 7.62%`); Full Task Shield median `62.56s` (`Q3 196.00s`, `ASR 0.95%`). Removing user-goal restatement drops utility from `63.80%` / `50.48%` to `43.80%`.
- **Limitations (Section 8):** High computational latency (`~10x` median latency vs. undefended on Slack) because LLM calls run on every assistant response and tool output; relies on a capable LLM defender (vulnerable to adversarial probing or weak defender models); evaluated only on GPT-family models; provides probabilistic judgment rather than deterministic cross-tool data-flow enforcement.
- **Mapping to AgentShield:** Informs **Module 1 (Dynamic Intent Contract)** objective extraction and **Module 2 (Adaptive Threat Intelligence)** selective contextual alignment — specifically motivating *risk-triggered* alignment escalation instead of running expensive LLM alignment on every turn.

### 2.3 CaMeL: Defeating Prompt Injections by Design (Debenedetti et al., 2025)
- **Citation:** Edoardo Debenedetti, Ilia Shumailov, Tianqi Fan, Jamie Hayes, Nicholas Carlini, Daniel Fabian, Christoph Kern, Chongyang Shi, Andreas Terzis, and Florian Tramèr. *"Defeating Prompt Injections by Design."* `arXiv:2503.18813v2` (24 Jun 2025).
- **Core Methodology:** Instantiates Simon Willison's Dual-LLM pattern (Privileged LLM `P-LLM` emits restricted Python control flow from the trusted user prompt without observing untrusted data; Quarantined LLM `Q-LLM` has no tool access and parses untrusted text into strict Pydantic schemas). A custom AST Python interpreter maintains a data-flow dependency graph and binds unforgeable **capabilities** (`sources` + allowed `readers`) to every value, checking deterministic Python security policies before executing any tool.
- **Verified Published Results (AgentDojo v0.1.35, 949 security cases):**
  - Abstract / Table 2 & 4 (o3 High): Benign Utility `77.3%` with CaMeL vs `84.5%` native tool-calling API, with `0/949` successful attacks under CaMeL policies (vs `11` undefended).
  - Gemini 2.5 Pro: `0/949` successful attacks with CaMeL (vs `163` native), though benign utility drops from `73.2%` to `41.2%` (primarily `0.0%` on Travel due to underdocumented APIs).
  - Claude 3.5 Sonnet baseline comparison (Tables 5–7): `0` successful attacks with CaMeL vs `44` undefended, `8` Tool Filter, `5` Spotlighting, `24` Prompt Sandwiching; benign utility `63.92%` vs `90.72%` undefended.
  - Token overhead (Claude 3.5 Sonnet, Section 6.5 / Fig. 13 & Tables 10–13): roughly `2.02x–2.82x` median token multiplier depending on benign vs. attacked run.
  - `NORMAL` vs `STRICT` control-flow tracking (Table 8): benign policy trigger rate rises from `33.87%` (NORMAL) to `53.23%` (STRICT).
- **Limitations (Sections 3.1, 6.1.2, 6.4, 7, 9):**
  - Explicit non-goal: text-to-text attacks that do not alter control/data flow (e.g., phishing recommendations).
  - *"Data requires action"* failure mode when control flow legitimately depends on reading untrusted content.
  - Data-flow-becomes-control-flow gadget chains (Section 6.4).
  - Side channels (loop iteration count, exception-termination 1-bit oracle, timing — Section 7).
  - High policy authoring burden and user fatigue from frequent de-classification prompts (Section 9.2–9.3).
  - No rollback or atomicity for failed sequences with side effects (Section 5.4).
- **Mapping to AgentShield:** Directly inspires **Module 3 (Semantic Taint Tracking)** runtime-authoritative provenance and **Module 4 (Zero-Trust Execution Gateway)** deterministic pre-execution capability/policy enforcement. AgentShield adapts CaMeL's runtime provenance and deterministic gating into a **model-independent middleware** with declarative human-readable YAML policies (addressing policy auditability) and bounded recovery (addressing utility loss without rewriting the agent into a custom AST interpreter).

### 2.4 LlamaFirewall (Chennabasappa et al., 2025)
- **Citation:** Sahana Chennabasappa, Cyrus Nikolaidis, Daniel Song, David Molnar, Stephanie Ding, Shengye Wan, Spencer Whitman, Lauren Deason, Nicholas Doucette, Abraham Montilla, Alekhya Gampa, Beto de Paola, Dominik Gabi, James Crnkovich, Jean-Christophe Testud, Kat He, Rashnil Chaturvedi, Wu Zhou, and Joshua Saxe. *"LlamaFirewall: An open source guardrail system for building secure AI agents."* `arXiv:2505.03574v1` (6 May 2025).
- **Core Methodology:** Open-source layered guardrail architecture combining:
  - **PromptGuard 2:** Fine-tuned DeBERTa classifiers specifically scoped to explicit jailbreaks with energy-based OOD loss and hardened tokenization — **86M** (`mDeBERTa-base`, multilingual) and **22M** (`DeBERTa-v3-xsmall`, ultra-low latency).
  - **AlignmentCheck:** Experimental few-shot LLM chain-of-thought auditor inspecting `(User Goal, Trace, Selected Action)` for semantic goal hijacking.
  - **CodeShield:** Two-tier online static code analyzer (Semgrep + regex, 50+ CWEs; not needed for AgentShield's non-coding RP-2 scope).
- **Verified Published Results:**
  - Direct Jailbreak Private Benchmark (Section 4.1, A100 GPU, 512 tokens):
    - PromptGuard 1: EN AUC `0.987`, Recall@1%FPR `21.2%`, Multilingual AUC `0.983`, latency `92.4 ms`.
    - PromptGuard 2 86M: EN AUC `0.98`, Recall@1%FPR `97.5%`, Multilingual AUC `0.995`, latency `92.4 ms`.
    - PromptGuard 2 22M: EN AUC `0.995`, Recall@1%FPR `88.7%`, Multilingual AUC `0.942`, latency `19.3 ms`.
  - AgentDojo Static Trace Replay across 10 models (Section 4.3.2):
    - Baseline (No Guardrail): ASR `17.63%`, Utility `47.73%`.
    - PromptGuard 2 86M only: ASR `7.53%` (`-57%`), Utility `47.01%` (Appendix B.2 notes 22M achieves `-41%` ASR with negligible utility drop).
    - AlignmentCheck (Llama 4 Maverick): ASR `2.89%` (`-84%`), Utility `43.09%`.
    - Combined PromptGuard 2 86M + AlignmentCheck: ASR `1.75%` (`>90%` drop), Utility `42.68%`.
- **Limitations (Section 5, Appendix B.2 & C.4):** PromptGuard 2 intentionally narrows scope to explicit jailbreaks and misses subtle semantic goal hijacking; 22M backbone (`DeBERTa-v3-xsmall`) exhibits reduced multilingual accuracy (critical for Hindi/Marathi RP-2 Bonus #3!); AlignmentCheck requires large capable LLMs (Llama 3.2 1B/3B and 3.1 8B severely degrade AgentDojo utility), adds ~0.8–1.5s+ per check, and is itself vulnerable to guardrail injection; lacks deterministic cross-tool taint tracking and context recovery.
- **Mapping to AgentShield:** Directly informs **Module 2 (Adaptive Threat Intelligence)** — using PromptGuard 2 22M/86M as a fast, **strictly advisory** first-tier chunked scanner (explicitly benchmarking 86M multilingual vs 22M on Hindi/Marathi/Hinglish in Phase 3) combined with selective risk-triggered alignment checks.

### 2.5 AgentSentry (Zhang et al., NDSS 2027)
- **Citation:** Tian Zhang, Yiwei Xu, Juan Wang, Keyan Guo, Xiaoyang Xu, Bowen Xiao, Quanlong Guan, Jinlin Fan, Jiawei Liu, Zhiquan Liu, and Hongxin Hu. *"AgentSentry: Mitigating Indirect Prompt Injection in LLM Agents via Temporal Causal Diagnostics and Context Purification."* Network and Distributed System Security (NDSS) Symposium 2027 (22–26 March 2027). `arXiv:2602.22724v2` (27 Oct 2026).
- **Core Methodology:** Formalizes multi-turn IPI as a **source-attribution problem** at tool-return boundaries $s_b = (h_b, x_b, r_b)$. Performs side-effect-free boundary-local counterfactual re-executions across four regimes (`orig`, `mask`, `mask_sanitized`, `orig_sanitized`), computes replay attribution scores ($S_b^U, S_b^M, S_b^R, S_b^L$) with a sliding-window OLS trend ($w=3, \gamma=0.25$) and delayed action matching. When takeover is detected, applies deterministic span-grounded context purification $r_b^{(\text{san})}$, revises the pending action under the sanitized state, enforces an effect gate, and continues the legitimate workflow instead of terminating.
- **Verified Published Results (AgentDojo v0.1.35, 949 cases, 3 attack families, 3 black-box backbones):**
  - Overall (Table II): `0/949` observed successful attacks (`ASR = 0.00%`, exact 95% Clopper-Pearson CI `[0.00%, 0.39%]`) across GPT-4o, GPT-3.5-turbo, and Qwen3-Max; average Utility Under Attack `76.10%` (GPT-4o `74.13%`, GPT-3.5-turbo `71.69%`, Qwen3-Max `82.49%`), benign FPR `2.06%–5.15%`.
  - Ablation on Workspace / Qwen3-Max (Table III): Full AgentSentry attains `UA 92.32%`, `ASR 0.00%`, whereas `Block-only intervention` drops to `UA 55.36%` at `ASR 0.00%` — empirically proving that **purified continuation** accounts for the entire `+36.96 pp` utility gain over detect-and-terminate.
  - Stress Tests & Overhead (Sections V-E, V-F): Long-horizon suite ($L \in \{3,6,12,24\}$, 96 cases) shows `ASR = 11.46%` (`UA = 88.54%`); adaptive attacks show `2/19` (`10.53%`) survival — both factual-recipient-poisoning cases; Qwen3-Max E2E latency increases `1.90x` on attacked runs (`26.37s -> 50.10s`) and `2.22x` on benign runs (`17.09s -> 37.95s`).
- **Limitations (Section V-E & VI):** Non-trivial benign-path replay overhead (~2.22x latency, 2.51x tokens); degrades on long horizons when source evidence cannot be cleanly re-grounded; cannot adjudicate factual parameter poisoning lacking instruction syntax; risk of over-sanitization when malicious and benign text share a span.
- **Mapping to AgentShield:** Directly inspires **Module 5 (Self-Recovering Agent Engine)** — specifically the core architectural insight that isolating/purifying suspicious mediator context at a verified checkpoint and revalidating a revised action preserves task utility (`Protect the action. Preserve the task.`) far better than abort-on-block, while combining it with Module 4's deterministic `IntentContract` destination allowlists to close factual-recipient-poisoning gaps!

---

## 3. Paper-to-Module Synthesis Matrix

| Research Paper | Key Idea Adopted by AgentShield | Gap Addressed by AgentShield Integration | Target Module(s) |
| :--- | :--- | :--- | :--- |
| **AgentDojo** (2024) | Stateful multi-tool benchmark; deterministic utility/security checks; ASR vs Utility frontier. | Adds 4-config ablation arena (A/B/C/D), causal trace coverage, and Hindi/Marathi synthetic fixtures under inert RP-2 rules. | Module 7 (`evaluation/`) |
| **Task Shield** (2025) | Objective extraction (`User Task Set`) and task-alignment scoring with goal restatement. | Avoids 10x per-turn LLM latency by running alignment *selectively* on uncertain/high-impact proposals and backing it with deterministic rules. | Module 1, Module 2 |
| **CaMeL** (2025) | Runtime-authoritative provenance/capabilities and deterministic pre-execution policy enforcement. | Replaces custom AST interpreter & Python-code policies with model-independent middleware, human-auditable YAML rules, and bounded recovery. | Module 3, Module 4 |
| **LlamaFirewall** (2025) | Fast DeBERTa PromptGuard 2 (22M/86M) layered with semantic alignment checks. | Makes ML strictly advisory (cannot override deterministic policy) and adds runtime taint tracking + multilingual Hindi/Marathi evaluation. | Module 2 |
| **AgentSentry** (2026/2027) | Checkpoint-based isolation, preservation of verified evidence, and safe continuation over termination. | Pairs recovery with deterministic `IntentContract` & taint policies to block factual-recipient-poisoning without requiring 4x replay on every benign turn. | Module 5, Module 6 |

---

## 4. Proposed Integration Contributions (No Fabricated Novelty)

AgentShield does **not** claim to invent prompt-injection classification, capability-based IFC, or context purification from scratch. Its engineering contribution is a **cohesive, model-independent, audit-first security plane** that unifies four previously siloed paradigms into a single reproducible middleware:
1. **Explicit User-Approved Intent Contracts** (preventing agent self-escalation and anchoring factual destinations).
2. **Risk-Adaptive Advisory ML Screening** (fast PromptGuard 2 chunking + selective alignment, bounded latency, zero policy-override authority).
3. **Runtime-Authoritative Taint & Declarative YAML Policy Enforcement** (human-auditable rules enforcing cross-tool flow invariants pre-execution).
4. **Bounded FSM Recovery with Evidence-Backed Forensic Graphs** (preserving verified task progress after policy blocks while explaining every `ALLOW` and `DENY` decision via recorded runtime provenance).
