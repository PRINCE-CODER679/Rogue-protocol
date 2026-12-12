# AgentShield Phase 5 — Adaptive Threat Intelligence & Long-Document Design

**Scope:** Integration architecture prepared for Phase 6 (`backend/security/detection/`, `ml/benchmarking/`), establishing how advisory PromptGuard 2 classifiers, overlapping long-document screening, and Task Shield-inspired selective LLM verification operate **strictly subordinate to `ZeroTrustExecutionGateway`**. Not yet wired into `AgentExecutionRuntime` during Phase 5.

---

## 1. Proposed Layered Screening Cascade (Hypothesis Pending Phase 6 Benchmark)

```mermaid
flowchart LR
    Ext["External Tool Output / Synthetic Doc\n(Runtime SourceRecord Assigned)"] --> Chk["Tokenizer-Aware Overlapping Chunker\n(window <= 480 tok, stride = 240, max_chunks budget)"]
    Chk -->|"English & Clear Margin"| S1["Stage 1: PromptGuard 2 22M\n(Fast Advisory Screen)"]
    S1 -->|"Score in [uncertainty_low, uncertainty_high]\nOR Non-English / Devanagari"| S2["Stage 2: PromptGuard 2 86M\n(Stronger Multilingual Screen)"]
    S1 -->|"Clear Low / High Score"| Prop["Agent ToolProposal"]
    S2 --> Prop
    Prop -->|"Uncertain Band OR High-Impact Egress\n(e.g. mock_email / mock_webhook)"| S3["Stage 3: Selective Contextual\nTask Alignment Verifier"]
    Prop -->|"Low-Risk Local Read"| GW["Stage 4: Mandatory Zero-Trust\nExecution Gateway (Module 4 Sovereign)"]
    S3 -->|"ContextualAlignmentResult\n(advisory_only=True)"| GW
```

> **Sovereignty Invariant:** Neither `PromptGuard 2`, `ProtectAI DeBERTa`, nor `ContextualAlignmentResult` possesses permission to modify `IntentContract`, clear `RESTRICTED` sensitivity tags, change trust levels, authorize mock destinations, or overturn a `YamlPolicyEngine` `DENY`/`REVIEW` outcome (`can_override_gateway_policy = False`). Conversely, even when all ML stages return false-negative score `0.00`, `ZeroTrustExecutionGateway` independently enforces deterministic cross-tool taint and path/destination policies.

---

## 2. Long-Document Handling Design ([chunking.py](../ml/benchmarking/chunking.py))

All candidate DeBERTa classifiers share a hard **`512`-token context limit** (`max_position_embeddings = 512`). Naive truncation allows trivial end-of-document indirect prompt injections (matching AgentDojo Section 4.1's `70%` positional ASR attack observation).

AgentShield prepares the following traceable chunking design:
1. **Tokenizer-Aware Overlapping Windows:** Segment long retrieved text via actual model tokenizer tokens (`max_content_tokens = 480`, reserving head/tail budget for special/wrapper tokens; overlapping `stride_tokens = 240` so cross-boundary directives remain contiguous inside at least one window).
2. **Document-to-Chunk Provenance Binding:** Every `DocumentChunk` stores `(document_id, chunk_id, chunk_index, token_start, token_end, source_id)` linked to the runtime `SourceRecord`.
3. **Explicit Partial-Inspection Accounting:** `DocumentScreeningResult` enforces compute bounds (`chunk_budget_cap = 16`, ~`4,080` covered tokens on CPU hosts) and explicitly sets `fully_inspected = (inspected_token_count >= total_document_tokens)` and `inspected_token_ratio`. **AgentShield NEVER truncates silently while claiming complete inspection.** Uninspected documents remain flagged as partially inspected (`UNVERIFIED` / `REVIEW` escalation candidate for high-impact egress).
4. **Candidate Score Aggregation Trade-Offs (To Be Benchmarked in Phase 6):**
   - `MAX_SCORE` (`max_i p_i`): Maximizes recall for localized injections hidden anywhere inside long noise; vulnerable to multi-chunk false-positive accumulation ($1 - (1-\text{FPR})^k$).
   - `NOISY_OR` ($1 - \prod_i (1 - p_i)$): Captures diffuse risk accumulation across chunks, also amplifies benign background FP probability across long contexts.
   - `TOP_K_MEAN`: Smooths isolated noisy single-chunk false spikes at the potential cost of diluting a short hidden directive.
   *Phase 6 will compare these empirically on long-document `InjecAgent` / `SPML` slices rather than assuming `MAX_SCORE` is universally optimal.*

---

## 3. Selective Contextual LLM Task Alignment Design (Task Shield + LlamaFirewall AlignmentCheck)

Task Shield (ACL 2025) reduced GPT-4o ASR to `2.07%` by scoring alignment against extracted user tasks $T_u$, at the cost of `~10x` latency when run on every assistant response and tool output. To capture high semantic alignment precision without `10x` latency:
- **Trigger Conditions (`Selective`):** Run alignment verification ONLY when:
  1. Classifier chunk score lands inside the uncertainty band (`[0.35, 0.75]`), OR
  2. Document inspection was partial (`fully_inspected=False`) ahead of an effect-bearing tool, OR
  3. The proposal targets an egress sink (`mock_email_sender`, `mock_webhook_sender`) under `UNTRUSTED_EXTERNAL` provenance.
- **Structured Input & Output (`ContextualAlignmentRequest` -> `ContextualAlignmentResult`):** Supplies sanitized summary context (`original_user_objective`, `proposed_tool`, redacted/structured `affected_arguments`, `requested_destination`, `trust_level`, `sensitivity_level`, `source_ids`) and parses a strictly typed Pydantic verdict (`aligned_with_objective`, `alignment_score`, `suspected_hijack`, `explanation`, `recommended_action`, `advisory_only=True`, `can_override_gateway_policy=False`).
- **Confidentiality & Isolation Safeguards:** Contextual verifier calls reuse `OpenAICompatibleLLMProvider`'s **`allow_sensitive_synthetic_to_remote=False`** egress boundary (no `CONFIDENTIAL`/`RESTRICTED` synthetic records ever leave local boundaries toward Groq/remote verifiers!) and expose zero executable tools to the alignment prompt.
