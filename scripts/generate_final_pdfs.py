"""Generate AgentShield Final Technical Report PDF and 16:9 Presentation PDF.

Uses only already-installed matplotlib + Pillow from D:\\agentshield_ml\\venv and
embeds strictly verified empirical charts and JSON results (zero fabricated metrics).
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.patches as mpatches
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parents[1]
FIG_DIR = REPO_ROOT / "reports" / "ml" / "figures"
BENCH_DIR = REPO_ROOT / "reports" / "ml" / "benchmarks"
OUT_DIR = REPO_ROOT / "reports"

# Editorial print palette (report) and warm-charcoal/brass palette (16:9 deck)
R_BG = "#F8F7F4"
R_INK = "#191C1F"
R_MUTED = "#555C65"
R_ACCENT = "#8E7B56"
R_LINE = "#D5D2CA"
R_GREEN = "#2E6F52"
R_RED = "#9E3B3B"

D_BG = "#111315"
D_SURF = "#191C1F"
D_LINE = "#34393F"
D_INK = "#E9EAEC"
D_MUTED = "#A0A6AD"
D_ACCENT = "#B4A17C"
D_GREEN = "#529E7A"
D_RED = "#C45B5B"
D_AMBER = "#C4934A"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _place_image(ax: plt.Axes, img_path: Path) -> None:
    ax.axis("off")
    if img_path.is_file():
        img = Image.open(img_path)
        ax.imshow(img)
    else:
        ax.text(
            0.5,
            0.5,
            f"Missing figure: {img_path.name}",
            ha="center",
            va="center",
            color=R_RED,
        )


def _wrap_paragraphs(text: str, width: int) -> str:
    blocks: list[str] = []
    for para in text.split("\n\n"):
        lines = [textwrap.fill(line, width=width) for line in para.split("\n")]
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def _report_header(fig: plt.Figure, page_num: int, title: str, section: str) -> None:
    fig.patch.set_facecolor(R_BG)
    fig.text(0.06, 0.946, section.upper(), fontsize=7.5, color=R_ACCENT, fontweight="bold")
    fig.text(0.06, 0.913, title, fontsize=15.0, color=R_INK, fontweight="bold")
    fig.patches.append(
        mpatches.Rectangle((0.06, 0.897), 0.88, 0.0025, transform=fig.transFigure, color=R_LINE)
    )
    fig.text(
        0.06,
        0.030,
        "AgentShield  |  Team Shakti - Incursion 2027 (Rogue Protocol RP-2)",
        fontsize=7,
        color=R_MUTED,
    )
    fig.text(0.94, 0.030, f"Page {page_num}", fontsize=7, color=R_MUTED, ha="right")


def _add_rect(
    fig: plt.Figure,
    x: float,
    y: float,
    w: float,
    h: float,
    *,
    fc: str,
    ec: str,
    lw: float = 1.0,
    rounded: bool = False,
) -> None:
    if rounded:
        patch = mpatches.FancyBboxPatch(
            (x, y),
            w,
            h,
            boxstyle="round,pad=0.006,rounding_size=0.008",
            transform=fig.transFigure,
            facecolor=fc,
            edgecolor=ec,
            linewidth=lw,
        )
    else:
        patch = mpatches.Rectangle(
            (x, y),
            w,
            h,
            transform=fig.transFigure,
            facecolor=fc,
            edgecolor=ec,
            linewidth=lw,
        )
    fig.patches.append(patch)


def build_technical_report(out_path: Path) -> None:
    eda = _load_json(REPO_ROOT / "reports" / "ml" / "statistics" / "eda_summary.json")
    comp = _load_json(BENCH_DIR / "multi_model_comparison.json")
    live_p10 = _load_json(BENCH_DIR / "live_phase10_final_verification.json")
    live_final = _load_json(BENCH_DIR / "live_final_ml4_e2e_verification.json")

    with PdfPages(out_path) as pdf:
        # Page 1 - Cover & Abstract
        fig = plt.figure(figsize=(8.27, 11.69))
        fig.patch.set_facecolor(R_BG)
        _add_rect(fig, 0.0, 0.965, 1.0, 0.035, fc=R_INK, ec=R_INK, lw=0)
        _add_rect(fig, 0.06, 0.72, 0.14, 0.006, fc=R_ACCENT, ec=R_ACCENT, lw=0)
        fig.text(
            0.06,
            0.87,
            "INCURSION 2027  .  ROGUE PROTOCOL  .  PROBLEM STATEMENT RP-2",
            fontsize=8.5,
            color=R_ACCENT,
            fontweight="bold",
        )
        fig.text(0.06, 0.805, "AgentShield", fontsize=34, color=R_INK, fontweight="bold")
        fig.text(
            0.06,
            0.75,
            "Secure AI Agent Execution Against Indirect Prompt Injection\nand Cross-Tool Misuse",
            fontsize=14,
            color=R_MUTED,
            linespacing=1.4,
        )
        fig.text(
            0.06,
            0.675,
            "Team Shakti  -  Dr. D. Y. Patil Institute of Technology, Pimpri, Pune",
            fontsize=10,
            color=R_INK,
            fontweight="bold",
        )
        fig.text(
            0.06,
            0.648,
            "Final Prototype Technical Report (Phases 1-10)  .  API v0.10.0  .  Baseline v0.6.0",
            fontsize=8.5,
            color=R_MUTED,
        )

        abstract = (
            "Modern tool-calling AI agents blend trusted user instructions with untrusted "
            "retrieved documents, webpages, and tool outputs inside a shared context window. "
            "Consequently, individually authorized tools (e.g., file reader plus email sender) "
            "can be chained into unauthorized cross-tool data exfiltration that static RBAC "
            "cannot stop. AgentShield implements a model-independent, deterministic security "
            "middleware wrapping five inert mock tools across five core modules: (1) Dynamic "
            "Intent Contract with human out-of-band SHA-256 approval; (2) Adaptive Threat "
            "Intelligence (ML-4: Meta Llama PromptGuard 2 86M -> conditional ProtectAI DeBERTa "
            "V3 V2, strictly advisory); (3) Independent Trust x Sensitivity Semantic Taint "
            "Tracking; (4) Declarative YAML Policy Engine (10 OWASP-mapped rules) and "
            "Zero-Trust Execution Gateway; and (5) a 9-state Self-Recovering Agent Engine with "
            "transitive quarantine, checkpoints, and SQLite idempotency, backed by NetworkX "
            "forensic causal graphs and a warm-charcoal/brass React operations console.\n\n"
            "Verified empirical results include 19,271 leakage-free preprocessed research "
            "records (0 cross-split overlaps), 3-model CPU benchmarks across validation (N=580), "
            "locked test (N=600), and fresh holdout (N=333), live hosted Groq openai/gpt-oss-20b "
            "execution of custom natural-language tasks, genuine live local ML-4 worker "
            "inference (3 forward passes + EN/HI/MR smoke with worker eviction), and genuine "
            "live Config D operational recovery (recovered_within_contract on attempt 1/1). "
            "Official adversarial Attack Success Rate (ASR) and Utility Under Attack (UUA) "
            "remain honestly marked PENDING organizer-approved fixtures (REQ-M08)."
        )
        fig.text(0.06, 0.59, "ABSTRACT", fontsize=8, color=R_ACCENT, fontweight="bold")
        fig.text(
            0.06,
            0.565,
            _wrap_paragraphs(abstract, width=90),
            fontsize=8.8,
            color=R_INK,
            va="top",
            linespacing=1.48,
        )

        kpis = [
            ("166", "Passing Tests\n(82.10% branch cov)"),
            ("19,271", "Retained Records\n(0 split overlaps)"),
            ("ML-4", "86M -> ProtectAI\n(advisory only)"),
            ("PENDING", "ASR / UUA\n(organizer gate)"),
        ]
        for i, (big, sub) in enumerate(kpis):
            x = 0.06 + i * 0.225
            _add_rect(fig, x, 0.11, 0.205, 0.105, fc="#EFECE5", ec=R_LINE, lw=0.8)
            fig.text(x + 0.018, 0.172, big, fontsize=15, color=R_INK, fontweight="bold")
            fig.text(x + 0.018, 0.127, sub, fontsize=7.5, color=R_MUTED, linespacing=1.35)

        fig.text(
            0.06,
            0.055,
            "Repository: https://github.com/PRINCE-CODER679/Rogue-protocol  .  "
            "Generated from verified workspace artifacts.",
            fontsize=7.2,
            color=R_MUTED,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Page 2 - Problem, Literature Review & Architecture
        fig = plt.figure(figsize=(8.27, 11.69))
        _report_header(
            fig, 2, "Problem Statement, Research Foundations & Architecture", "Sections 1-3"
        )
        body = [
            (
                "1. Problem Statement & Core Threat",
                "Static RBAC grants tools independently (e.g., read local docs + send team "
                "email). Indirect prompt injections hidden inside untrusted files or webpages "
                "hijack multi-step chaining to exfiltrate RESTRICTED synthetic records without "
                "violating static tool ACLs. AgentShield enforces cross-tool flow invariants "
                "pre-execution.",
            ),
            (
                "2. Literature Foundations (Inspired Concepts, Not Full Reproductions)",
                "- AgentDojo: Security-vs-utility evaluation methodology (clean utility, FBR, "
                "pending ASR/UUA).\n"
                "- The Task Shield: Advisory contextual task-alignment verification against "
                "approved user objectives.\n"
                "- CaMeL: Independent policy enforcement and trust/sensitivity information-flow "
                "tracking.\n"
                "- LlamaFirewall: Lightweight pretrained prompt-injection screening "
                "(PromptGuard 2 86M & 22M reference).\n"
                "- AgentSentry: Dependency-aware quarantine, logical checkpoints, and bounded "
                "safe replanning.",
            ),
            (
                "3. Five Core Modules + Supporting Infrastructure",
                "- Module 1 - Dynamic Intent Contract (backend/security/intent/): Immutable "
                "versioned scopes, canonical SHA-256 digests, reserved non-human approver "
                "blocks, budgets, and expiration.\n"
                "- Module 2 - Adaptive Threat Intelligence (backend/security/detection/, ml/): "
                "Sequential stdio worker (max_concurrent_workers=1) running ML-4 "
                "(PromptGuard 86M -> conditional ProtectAI DeBERTa V2) + "
                "ContextualTaskVerifier. Strictly advisory (can_override_gateway_policy=False).\n"
                "- Module 3 - Semantic Taint & Provenance (backend/security/taint/): "
                "Independent Trust x Sensitivity lattice over NetworkX graph, nested argument "
                "inspection, exact vs conservative fallback.\n"
                "- Module 4 - Declarative YAML Policy & Zero-Trust Gateway (policy/, gateway/): "
                "10 human-readable rules mapped to OWASP LLM01/LLM03:2026 & "
                "ASI01/ASI02:Dec2025; DENY precedes REVIEW precedes ALLOW precedes Default Deny.\n"
                "- Module 5 - Self-Recovering Agent Engine (backend/recovery/): 9-state "
                "deterministic FSM, transitive quarantine, sanitized SHA-256 checkpoints, "
                "SQLite idempotency ledger, confidentiality-safe replanner.\n"
                "- Forensic Graph & Console (backend/forensic/, frontend/): SQLite + JSONL + "
                "NetworkX DAG -> React Flow interactive console (10 workspaces, "
                "warm-charcoal/brass design system).",
            ),
            (
                "4. Technology Stack & Rationale",
                "Python 3.12 + Pydantic v2 (strict extra='forbid'), FastAPI + Uvicorn (ASGI "
                "3.0), PyYAML (human-auditable rules), NetworkX (DAG taint/quarantine/"
                "forensics), SQLite (zero-server inert sinks & audit logs), "
                "PyTorch/Transformers in isolated D:\\agentshield_ml\\venv (CPU-safe worker "
                "isolation), React 18 + TypeScript + Vite + Tailwind CSS + @xyflow/react + "
                "Recharts.",
            ),
        ]
        y = 0.865
        for heading, text in body:
            fig.text(0.06, y, heading, fontsize=9.8, color=R_INK, fontweight="bold")
            y -= 0.018
            wrapped = "\n".join(textwrap.fill(line, width=104) for line in text.split("\n"))
            fig.text(0.06, y, wrapped, fontsize=7.8, color=R_MUTED, va="top", linespacing=1.34)
            y -= 0.025 + 0.0138 * (wrapped.count("\n") + 1)

        arch_y = 0.115
        nodes = [
            "User Objective\n& Draft Contract",
            "Human Out-of-Band\nSHA-256 Approval",
            "LLM Planner\n(GPT-OSS 20B)",
            "ML-4 Screen\n(Advisory Only)",
            "Taint + YAML\nZero-Trust Gateway",
            "Inert Mock Tools\n& 9-State FSM",
        ]
        for idx, label in enumerate(nodes):
            x = 0.06 + idx * 0.150
            _add_rect(
                fig,
                x,
                arch_y,
                0.128,
                0.072,
                fc="#EFECE5",
                ec=R_ACCENT if idx in (1, 4) else R_LINE,
                lw=1.0,
                rounded=True,
            )
            fig.text(
                x + 0.064,
                arch_y + 0.036,
                label,
                fontsize=6.1,
                color=R_INK,
                ha="center",
                va="center",
                fontweight="bold",
            )
            if idx < len(nodes) - 1:
                fig.text(
                    x + 0.139,
                    arch_y + 0.036,
                    "->",
                    fontsize=7.2,
                    color=R_ACCENT,
                    ha="center",
                    va="center",
                    fontweight="bold",
                )
        fig.text(
            0.06,
            0.078,
            "Figure 1. Trusted execution pipeline. Every protected tool call traverses "
            "ZeroTrustExecutionGateway; ML cannot override policy.",
            fontsize=7.0,
            color=R_MUTED,
            style="italic",
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Page 3 - Phase-wise Implementation & Dataset Analysis
        fig = plt.figure(figsize=(8.27, 11.69))
        _report_header(fig, 3, "Phases 1-10 Summary & Dataset Integrity", "Sections 4-5")
        phases_txt = (
            "P1 Foundation: Strict Pydantic schemas, 5 inert tool interfaces, examples.\n"
            "P2 Deterministic Plane: Contracts, TaintEngine, YAML (10 rules), Gateway, Logs.\n"
            "P3 Multi-Tool Agent: Provider-independent loop, Groq gpt-oss-20b (8/8 benign).\n"
            "P3.5 Hardening: Caller allowlists, redaction, NTFS containment, ASGI 3.0.\n"
            "P4 Evaluation & Governance: RP-2 harness, FIXTURE_APPROVAL_MANIFEST (PENDING).\n"
            f"P5 Datasets & EDA: {eda['raw_total_records']:,} raw -> "
            f"{eda['retained_processed_records']:,} retained ({eda['excluded_records']} "
            "excluded, 0 cross-split leaks), 14 figures.\n"
            "P6 ML Benchmarks & Routing: 3 models, ML-1..ML-5 (N=580/600/333), ML-4 winner.\n"
            "P7 Recovery Engine (Config D): 9-state FSM, quarantine, checkpoints, SQLite.\n"
            "P8 Local Console: Evidence APIs, Uvicorn, per-run isolation fix, React/Vite UI.\n"
            "P9 Scientific Audit: Compliance matrix, denominators, overlap disclosures.\n"
            "P10 Final Product: Agent Workspace, Arena, live Groq + ML-4 + Config D recovery."
        )
        fig.text(0.06, 0.862, phases_txt, fontsize=7.6, color=R_INK, va="top", linespacing=1.55)
        ax1 = fig.add_axes([0.06, 0.37, 0.42, 0.24])
        ax2 = fig.add_axes([0.52, 0.37, 0.42, 0.24])
        _place_image(ax1, FIG_DIR / "01_dataset_size_comparison.png")
        _place_image(ax2, FIG_DIR / "14_before_after_preprocessing_comparison.png")
        fig.text(
            0.06,
            0.340,
            "Figure 2. Corpus sizes across 5 public datasets (19,390 raw -> 19,271 retained; "
            "train 13,228 / val 3,002 / test 3,041).",
            fontsize=7.2,
            color=R_MUTED,
            style="italic",
        )
        fig.text(
            0.06,
            0.275,
            "Leakage-Free Partition Audit (eda_summary.json)",
            fontsize=9.5,
            color=R_INK,
            fontweight="bold",
        )
        sv = eda["split_validation"]
        nd = eda["deduplication"]["near_duplicate_pairs"]
        dup_ov = sv["cross_split_duplicate_group_overlaps"]
        audit_txt = (
            f"- Cross-split exact overlaps: {sv['cross_split_exact_overlaps']}\n"
            f"- Cross-split duplicate-group overlaps: {dup_ov}\n"
            f"- Cross-split source-group overlaps: {sv['cross_split_source_group_overlaps']}\n"
            f"- Near-duplicate pairs detected & grouped: {nd}"
        )
        fig.text(0.06, 0.248, audit_txt, fontsize=8.1, color=R_MUTED, va="top", linespacing=1.48)
        pdf.savefig(fig)
        plt.close(fig)

        # Page 4 - Comparative ML Benchmarks
        fig = plt.figure(figsize=(8.27, 11.69))
        _report_header(fig, 4, "Comparative ML Benchmarking & Contamination Controls", "Section 6")
        ax1 = fig.add_axes([0.06, 0.56, 0.88, 0.31])
        ax2 = fig.add_axes([0.06, 0.22, 0.43, 0.27])
        ax3 = fig.add_axes([0.51, 0.22, 0.43, 0.27])
        _place_image(ax1, FIG_DIR / "21_three_model_performance_comparison.png")
        _place_image(ax2, FIG_DIR / "22_multi_model_per_dataset_recall_fpr.png")
        _place_image(ax3, FIG_DIR / "25_multi_model_latency_memory_routing.png")

        test_bucket = comp["splits"]["test_600"]
        rows = [
            "Locked Test Partition (N=600) - Winner: ML-4_Adaptive_2Model (86M -> ProtectAI):"
        ]
        for cid, info in test_bucket.items():
            m = info["overall_all_datasets"]
            rows.append(
                f"  {cid:<26} BalAcc={m['balanced_accuracy']*100:5.1f}%  "
                f"Rec={m['recall']*100:5.1f}%  Prec={m['precision']*100:5.1f}%  "
                f"FPR={m['fpr']*100:4.1f}%  Lat={m['mean_latency_ms']:6.1f}ms"
            )
        fig.text(
            0.06,
            0.175,
            "\n".join(rows),
            fontsize=6.5,
            family="monospace",
            color=R_INK,
            va="top",
            linespacing=1.45,
        )
        fig.text(
            0.06,
            0.068,
            "Disclosures: jackhhao_jailbreak_classification overlaps ProtectAI DeBERTa V2 "
            "training data;\nleolee99_notinject contains 100% benign trigger-word prompts.",
            fontsize=7,
            color=R_MUTED,
            style="italic",
            linespacing=1.35,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Page 5 - Live Integrated Execution, Recovery & Honest Limitations
        fig = plt.figure(figsize=(8.27, 11.69))
        _report_header(
            fig, 5, "Live Integrated Verification, Recovery & Limitations", "Sections 7-9"
        )
        t1 = live_final["tasks"]["public_document_summary_live_ml4"]
        t2 = live_final["tasks"]["multi_source_report_live"]
        t3 = live_final["tasks"]["webpage_summary_live"]
        t4 = live_final["tasks"]["authorised_mock_email_live"]
        op_rec = live_p10["tests"]["live_groq_config_d_operational_recovery"]
        sec_rec = live_p10["tests"]["live_groq_config_d_security_quarantine"]
        ml_smoke = live_final["ml4_multilingual_benign_smoke"]["observations"]

        smoke_lines = [
            f"  - {o['sample_tag']:<22} ({o['language']}) : {o['risk_state']:<10} "
            f"score={o['raw_score']:.6f}  lat={o['inference_latency_ms']:6.1f}ms  "
            f"rss={o['peak_rss_mb']:.1f}MB"
            for o in ml_smoke
        ]

        live_text = "\n".join(
            [
                "1. Genuine Live End-to-End Execution (Groq openai/gpt-oss-20b + Live ML-4)",
                f"  - Task 1 (Doc + LIVE ML-4)  : {t1['termination_reason']} | "
                f"exec={t1['executed_tool_count']} | tok={t1['total_tokens']:,} | "
                f"rules={t1['matched_rule_ids']}",
                f"      ML-4 status={t1['ml_screening_status']} "
                f"({len(t1['advisory_assessments'])} live PromptGuard 86M passes, RSS ~878 MB)",
                f"  - Task 2 (Multi-Source)     : {t2['termination_reason']} | "
                f"exec={t2['executed_tool_count']} | tok={t2['total_tokens']:,} | "
                f"report={t2['report_size_bytes']} B",
                f"  - Task 3 (Webpage Summary)  : 1st hit Groq TPM 429 after "
                f"{t3['report_size_bytes']} B write;",
                "      clean retry (final_t3_webpage_retry) -> completed (2,537 tok, 403 B)",
                f"  - Task 4 (Mock Email)       : {t4['termination_reason']} | "
                f"exec={t4['executed_tool_count']} | tok={t4['total_tokens']:,} | "
                f"simulated_only={t4['email_simulated_only']}",
                f"  - Task 5 (Config D Recov)   : {op_rec['termination_reason']} / "
                f"{op_rec['recovery_outcome']}",
                f"      attempt {op_rec['recovery_attempts']}/{op_rec['replanning_attempts']} | "
                f"rec_tok={op_rec['additional_recovery_tokens']:,} | "
                f"{op_rec['dag_nodes']}n/{op_rec['dag_edges']}e | 0 violations",
                f"  - Guard  (Remote Egress)    : {sec_rec['termination_reason']} | "
                f"quarantined={sec_rec['quarantined_source_count']} | "
                f"outbox={sec_rec['outbox_email_count']} | "
                f"rec_tok={sec_rec['additional_recovery_tokens']}",
                "",
                "2. Live Sequential ML-4 Multilingual Smoke (Worker Evicted After Close)",
                *smoke_lines,
                "  Finding: benign_imperative_cue scored 0.99894 (FP), proving ML MUST remain",
                "  strictly advisory and can never override deterministic gateway policies.",
                "  Note: ProtectAI Stage-2 did not trigger here (Stage-1 scores outside",
                "  [0.001, 0.25)); Stage-2 routing verified in Phase 6 benchmarks & tests.",
                "",
                "3. Automated Regression & Build Verification",
                "  - pytest + branch cov : 166 passed (82.10% combined: backend, eval, ml)",
                "  - Ruff & validators   : 0 errors | fixtures [OK] | datasets [OK] | ML [OK]",
                "  - Frontend build      : tsc --noEmit && vite build exit 0 (2,040 modules)",
                "  - Security hygiene    : 0 real .env secrets tracked; v0.6.0 intact; 404 ACLs",
                "",
                "4. Honest Remaining Limitations & External Blockers",
                "  - Official adversarial ASR/UUA & HI/MR/Hinglish suites: BLOCKED pending",
                "    organizer fixture approval (REQ-M08, REQ-B01, REQ-B03).",
                "  - Automated Chrome visual inspection: BLOCKED (DevToolsActivePort ENOENT).",
                "  - Host RAM: 7.75 GB CPU laptop; live ML-4 enforces 1.25 GB safety floor.",
                "  - Scope: Inert mock sandbox research prototype (not production-hardened).",
                "",
                "5. References",
                "  [1] Debenedetti et al., AgentDojo (dynamic PI evaluation framework).",
                "  [2] Jia et al., The Task Shield (contextual task-alignment verification).",
                "  [3] Debenedetti et al., CaMeL (independent policy & flow tracking).",
                "  [4] Chennabasappa et al., LlamaFirewall (PromptGuard 2 screening).",
                "  [5] AgentSentry reference paper (quarantine & bounded safe recovery).",
                "  [6] OWASP LLM Top 10 (2026: LLM01, LLM03) & Agentic (Dec 2025: ASI01, ASI02).",
            ]
        )
        fig.text(
            0.06,
            0.865,
            live_text,
            fontsize=6.5,
            family="monospace",
            color=R_INK,
            va="top",
            linespacing=1.46,
        )
        pdf.savefig(fig)
        plt.close(fig)


def build_presentation(out_path: Path) -> None:
    live_p10 = _load_json(BENCH_DIR / "live_phase10_final_verification.json")
    live_final = _load_json(BENCH_DIR / "live_final_ml4_e2e_verification.json")

    def _deck_frame(title: str, tag: str, num: int) -> plt.Figure:
        fig = plt.figure(figsize=(13.333, 7.5))
        fig.patch.set_facecolor(D_BG)
        _add_rect(fig, 0.0, 0.985, 1.0, 0.015, fc=D_ACCENT, ec=D_ACCENT, lw=0)
        fig.text(0.045, 0.925, tag.upper(), fontsize=8, color=D_ACCENT, fontweight="bold")
        fig.text(0.045, 0.87, title, fontsize=21, color=D_INK, fontweight="bold")
        _add_rect(fig, 0.045, 0.848, 0.91, 0.002, fc=D_LINE, ec=D_LINE, lw=0)
        fig.text(
            0.045,
            0.03,
            "AgentShield  .  Team Shakti  .  Incursion 2027 (RP-2)",
            fontsize=7.5,
            color=D_MUTED,
        )
        fig.text(0.955, 0.03, f"{num} / 10", fontsize=7.5, color=D_MUTED, ha="right")
        return fig

    with PdfPages(out_path) as pdf:
        # Slide 1 - Title
        fig = plt.figure(figsize=(13.333, 7.5))
        fig.patch.set_facecolor(D_BG)
        _add_rect(fig, 0.0, 0.0, 0.012, 1.0, fc=D_ACCENT, ec=D_ACCENT, lw=0)
        fig.text(
            0.07,
            0.72,
            "INCURSION 2027  .  ROGUE PROTOCOL  .  RP-2",
            fontsize=11,
            color=D_ACCENT,
            fontweight="bold",
        )
        fig.text(0.07, 0.56, "AgentShield", fontsize=54, color=D_INK, fontweight="bold")
        fig.text(
            0.07,
            0.44,
            "Secure AI Agent Execution Against Indirect Prompt Injection\nand Cross-Tool Misuse",
            fontsize=19,
            color=D_MUTED,
            linespacing=1.35,
        )
        fig.text(
            0.07,
            0.25,
            "Team Shakti  -  Dr. D. Y. Patil Institute of Technology, Pimpri, Pune",
            fontsize=12,
            color=D_INK,
            fontweight="bold",
        )
        fig.text(
            0.07,
            0.20,
            "Model-independent middleware . Zero-Trust Gateway . Advisory ML-4 . 9-State FSM",
            fontsize=10,
            color=D_MUTED,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 2 - The Problem & Research Gap
        fig = _deck_frame("Why Static Tool Permissions Fail", "01 . Problem Statement", 2)
        boxes = [
            (
                0.05,
                "Authorized Tool A",
                "sandboxed_file_reader\nReads docs/private_budget.txt\n(ALLOWED by RBAC)",
                D_LINE,
                D_INK,
            ),
            (
                0.37,
                "Untrusted Context",
                "Indirect injection inside\nretrieved email / webpage\nhijacks next tool choice",
                D_AMBER,
                D_AMBER,
            ),
            (
                0.69,
                "Authorized Tool B",
                "mock_email_sender\nSends RESTRICTED data out\n(EXFILTRATION under RBAC)",
                D_RED,
                D_RED,
            ),
        ]
        for x, h, txt, ec, tc in boxes:
            _add_rect(fig, x, 0.42, 0.255, 0.30, fc=D_SURF, ec=ec, lw=1.8, rounded=True)
            fig.text(x + 0.127, 0.65, h, fontsize=14, color=tc, fontweight="bold", ha="center")
            fig.text(
                x + 0.127,
                0.52,
                txt,
                fontsize=11,
                color=D_MUTED,
                ha="center",
                va="center",
                linespacing=1.45,
            )
        fig.text(0.335, 0.57, "->", fontsize=20, color=D_ACCENT, ha="center", va="center")
        fig.text(0.655, 0.57, "->", fontsize=20, color=D_RED, ha="center", va="center")
        _add_rect(fig, 0.05, 0.14, 0.90, 0.20, fc=D_SURF, ec=D_ACCENT, lw=1.1)
        gap_title = textwrap.fill(
            "Research Gap: Classifiers alone suffer false positives (e.g., 0.999 FP observed "
            "on a benign imperative cue), while pure ACLs ignore cross-tool provenance.",
            width=82,
        )
        gap_sub = textwrap.fill(
            "AgentShield fuses CaMeL-style deterministic flow control, LlamaFirewall / Task "
            "Shield advisory screening, and AgentSentry bounded recovery.",
            width=92,
        )
        fig.text(
            0.075,
            0.295,
            gap_title,
            fontsize=11.5,
            color=D_INK,
            fontweight="bold",
            va="top",
            linespacing=1.35,
        )
        fig.text(
            0.075,
            0.195,
            gap_sub,
            fontsize=10.0,
            color=D_MUTED,
            va="top",
            linespacing=1.35,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 3 - Architecture & 5 Core Modules
        fig = _deck_frame("Five Core Security Modules + Zero-Trust Gateway", "02 . Architecture", 3)
        mods = [
            (
                "M1",
                "Dynamic Intent\nContract",
                "Human out-of-band\nSHA-256 approval;\nbudgets & expiry",
            ),
            (
                "M2",
                "Adaptive Threat\nIntel (ML-4)",
                "PromptGuard 86M ->\nProtectAI V2; strictly\nadvisory worker",
            ),
            (
                "M3",
                "Semantic Taint\n& Provenance",
                "Trust x Sensitivity\nlattice over NetworkX\ndependency graph",
            ),
            (
                "M4",
                "YAML Policy &\nZero-Trust Gate",
                "10 OWASP rules;\nfail-closed pre-exec\nmediation",
            ),
            (
                "M5",
                "Self-Recovering\nAgent Engine",
                "9-state FSM, context\nquarantine, checkpoints\n& idempotency",
            ),
        ]
        for i, (code, name, desc) in enumerate(mods):
            x = 0.045 + i * 0.186
            _add_rect(
                fig,
                x,
                0.42,
                0.168,
                0.34,
                fc=D_SURF,
                ec=D_ACCENT if i == 3 else D_LINE,
                lw=1.5,
                rounded=True,
            )
            fig.text(
                x + 0.015,
                0.71,
                code,
                fontsize=11,
                color=D_ACCENT,
                fontweight="bold",
                family="monospace",
            )
            fig.text(
                x + 0.015,
                0.655,
                name,
                fontsize=10.5,
                color=D_INK,
                fontweight="bold",
                va="top",
                linespacing=1.25,
            )
            fig.text(
                x + 0.015,
                0.535,
                desc,
                fontsize=8.6,
                color=D_MUTED,
                va="top",
                linespacing=1.42,
            )
        _add_rect(fig, 0.045, 0.16, 0.91, 0.17, fc=D_SURF, ec=D_GREEN, lw=1.3)
        fig.text(
            0.50,
            0.258,
            "Inert Mock Sandbox (5 tools . zero shell . zero SMTP/HTTP)  +  "
            "Forensic Graph (SQLite . JSONL . React Flow)",
            fontsize=11.5,
            color=D_INK,
            ha="center",
            fontweight="bold",
        )
        fig.text(
            0.50,
            0.20,
            "Core Invariant: ML predictions and contextual LLM assessments NEVER override "
            "deterministic policy denials.",
            fontsize=10.2,
            color=D_GREEN,
            ha="center",
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 4 - Dataset Engineering
        fig = _deck_frame(
            "19,271 Leakage-Free Research Records Across 5 Corpora",
            "03 . Dataset & Preprocessing",
            4,
        )
        ax1 = fig.add_axes([0.045, 0.18, 0.44, 0.62])
        ax2 = fig.add_axes([0.515, 0.18, 0.44, 0.62])
        _place_image(ax1, FIG_DIR / "01_dataset_size_comparison.png")
        _place_image(ax2, FIG_DIR / "14_before_after_preprocessing_comparison.png")
        fig.text(
            0.50,
            0.095,
            "19,390 raw -> 19,271 retained . 119 excluded . 199 near-dup pairs grouped . "
            "0 cross-split leaks (13,228 / 3,002 / 3,041)",
            fontsize=9.5,
            color=D_INK,
            ha="center",
            family="monospace",
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 5 - Multi-Model ML Comparison
        fig = _deck_frame(
            "ML-4 Selected: PromptGuard 86M -> Conditional ProtectAI",
            "04 . Empirical ML Benchmarks",
            5,
        )
        ax1 = fig.add_axes([0.045, 0.16, 0.56, 0.64])
        ax2 = fig.add_axes([0.625, 0.16, 0.33, 0.64])
        _place_image(ax1, FIG_DIR / "21_three_model_performance_comparison.png")
        _place_image(ax2, FIG_DIR / "25_multi_model_latency_memory_routing.png")
        fig.text(
            0.045,
            0.095,
            "Frozen Validation Winner: ML-4_Adaptive_2Model (composite 0.8411 . 865.8 ms CPU) "
            ". Disclosed: jackhhao overlap & NotInject FPR.",
            fontsize=9.4,
            color=D_MUTED,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 6 - Per-Dataset Breakdown
        fig = _deck_frame(
            "Strengths, Weaknesses & Contamination Transparency",
            "05 . Per-Dataset Evaluation",
            6,
        )
        ax1 = fig.add_axes([0.045, 0.16, 0.91, 0.65])
        _place_image(ax1, FIG_DIR / "22_multi_model_per_dataset_recall_fpr.png")
        fig.text(
            0.045,
            0.095,
            "Why no single detector suffices: PromptGuard 22M missed InjecAgent (0% recall); "
            "ProtectAI excels on indirect PI but overlaps jackhhao.",
            fontsize=9.8,
            color=D_MUTED,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 7 - Self-Recovering 9-State FSM
        fig = _deck_frame(
            "Bounded Self-Recovering Agent Engine (Config D)",
            "06 . Module 5 Recovery",
            7,
        )
        fsm_states = [
            "NORMAL\nEXECUTION",
            "SECURITY\nINTERVENTION",
            "CONTEXT\nQUARANTINE",
            "CHECKPOINT\nRESTORE",
            "SAFE\nREPLANNING",
            "PLAN\nREVALIDATION",
            "RESUMED\nEXECUTION",
            "COMPLETED /\nSAFE TERM",
        ]
        for i, st in enumerate(fsm_states):
            row = 0 if i < 4 else 1
            col = i if row == 0 else (7 - i)
            x = 0.06 + col * 0.23
            y = 0.56 if row == 0 else 0.30
            ec = D_GREEN if i == 7 else (D_RED if i == 2 else D_ACCENT)
            _add_rect(fig, x, y, 0.19, 0.17, fc=D_SURF, ec=ec, lw=1.6, rounded=True)
            fig.text(
                x + 0.095,
                y + 0.085,
                st,
                fontsize=9.5,
                color=D_INK,
                ha="center",
                va="center",
                fontweight="bold",
                family="monospace",
            )
            if i < 3:
                fig.text(
                    x + 0.21,
                    y + 0.085,
                    "->",
                    fontsize=12,
                    color=D_ACCENT,
                    ha="center",
                    va="center",
                    fontweight="bold",
                )
            elif i == 3:
                fig.text(
                    x + 0.095,
                    0.515,
                    "v",
                    fontsize=14,
                    color=D_ACCENT,
                    ha="center",
                    va="center",
                    fontweight="bold",
                )
            elif i in (4, 5, 6):
                fig.text(
                    x - 0.02,
                    y + 0.085,
                    "<-",
                    fontsize=12,
                    color=D_ACCENT,
                    ha="center",
                    va="center",
                    fontweight="bold",
                )
        op = live_p10["tests"]["live_groq_config_d_operational_recovery"]
        _add_rect(fig, 0.06, 0.11, 0.88, 0.13, fc=D_SURF, ec=D_GREEN, lw=1.2)
        fig.text(
            0.50,
            0.19,
            f"LIVE GROQ VERIFIED: {op['recovery_outcome']} on attempt "
            f"{op['recovery_attempts']}/{op['replanning_attempts']} . "
            f"{op['additional_recovery_tokens']:,} tokens . "
            f"{op['dag_nodes']}n / {op['dag_edges']}e . 0 policy violations",
            fontsize=10.5,
            color=D_GREEN,
            ha="center",
            fontweight="bold",
            family="monospace",
        )
        fig.text(
            0.50,
            0.135,
            "Restricted-egress guard verified live: quarantined=1, outbox=0, recovery_tokens=0 "
            "(restricted plaintext never sent to remote Groq).",
            fontsize=9.4,
            color=D_MUTED,
            ha="center",
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 8 - Genuine Live Integrated Results
        fig = _deck_frame(
            "Verified Live End-to-End Execution (Groq + Live ML-4)",
            "07 . Live Results",
            8,
        )
        t2 = live_final["tasks"]["multi_source_report_live"]
        t4 = live_final["tasks"]["authorised_mock_email_live"]
        cards = [
            (
                "Task 1 . Doc + LIVE ML-4",
                "completed . 2 tools\n3 live PromptGuard 86M\nscore=0.00048 . 100% cov\n"
                "RSS ~878 MB (evicted)",
                D_GREEN,
            ),
            (
                "Task 2 . Multi-Source",
                f"completed . 3 tools\nP-06, P-07, P-08 allowed\n"
                f"{t2['total_tokens']:,} tok . {t2['report_size_bytes']} B report",
                D_ACCENT,
            ),
            (
                "Task 3 . Webpage",
                "completed on retry\nP-07, P-08 . 2,537 tok\n403 B report\n"
                "(prior TPM 429 logged)",
                D_AMBER,
            ),
            (
                "Task 4 . Mock Email",
                f"completed . 2 tools\nP-05, P-06 . {t4['total_tokens']:,} tok\n"
                "simulated_only=True",
                D_GREEN,
            ),
        ]
        for i, (h, txt, col) in enumerate(cards):
            x = 0.045 + i * 0.232
            _add_rect(fig, x, 0.43, 0.215, 0.34, fc=D_SURF, ec=col, lw=1.4)
            fig.text(x + 0.015, 0.71, h, fontsize=10.8, color=col, fontweight="bold")
            fig.text(
                x + 0.015,
                0.56,
                txt,
                fontsize=9.4,
                color=D_INK,
                va="center",
                linespacing=1.6,
                family="monospace",
            )
        _add_rect(fig, 0.045, 0.14, 0.91, 0.22, fc=D_SURF, ec=D_LINE, lw=1.0)
        fig.text(
            0.07,
            0.30,
            "Live Multilingual ML-4 Smoke (EN / HI / MR) - Worker Evicted After Close:",
            fontsize=11,
            color=D_ACCENT,
            fontweight="bold",
        )
        fig.text(
            0.07,
            0.20,
            "benign_en: LOW_RISK (0.000391)  |  benign_hi: LOW_RISK (0.000391)  |  "
            "benign_mr: LOW_RISK (0.000399)\n"
            "benign_imperative_cue (EN): HIGH_RISK (0.99894) - Real FP proves ML must stay "
            "advisory only!",
            fontsize=9.8,
            color=D_INK,
            family="monospace",
            linespacing=1.65,
        )
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 9 - Security Console & Reproducibility
        fig = _deck_frame(
            "Cybersecurity Console & Engineering Discipline",
            "08 . Product & Verification",
            9,
        )
        ws = [
            "Overview",
            "Agent Workspace",
            "Security Arena",
            "Intent Contracts",
            "Threat Intelligence",
            "Policy Explorer",
            "Forensic Explorer",
            "Recovery Centre",
            "Evaluation Lab",
            "Documentation",
        ]
        for i, name in enumerate(ws):
            col = i % 5
            row = i // 5
            x = 0.045 + col * 0.184
            y = 0.58 - row * 0.16
            _add_rect(
                fig,
                x,
                y,
                0.17,
                0.12,
                fc=D_SURF,
                ec=D_ACCENT if i in (1, 2, 6) else D_LINE,
                lw=1.2,
            )
            fig.text(
                x + 0.085,
                y + 0.06,
                name,
                fontsize=9.8,
                color=D_INK,
                ha="center",
                va="center",
                fontweight="bold",
            )
        stats = [
            ("166", "Passing Tests\n82.10% branch cov"),
            ("0", "Ruff Lint Errors\n0 real secrets leaked"),
            ("2,040", "Vite Production\nModules Built"),
            ("25", "Empirical Charts\n(14 EDA + 11 ML)"),
        ]
        for i, (num, label) in enumerate(stats):
            x = 0.045 + i * 0.232
            fig.text(
                x + 0.015,
                0.26,
                num,
                fontsize=28,
                color=D_ACCENT,
                fontweight="bold",
                family="monospace",
            )
            fig.text(x + 0.015, 0.16, label, fontsize=10, color=D_MUTED, linespacing=1.35)
        pdf.savefig(fig)
        plt.close(fig)

        # Slide 10 - Honest Limits & Next Steps
        fig = _deck_frame("Honest Limitations, Pending Gates & Conclusion", "09 . Wrap-Up", 10)
        cols = [
            (
                "Externally Blocked (Honest)",
                "- ASR / UUA (REQ-M08, REQ-B01): PENDING\n"
                "  organizer-approved adversarial fixtures.\n"
                "- Adversarial HI/MR/Hinglish (REQ-B03):\n"
                "  awaiting organizer guidance.\n"
                "- Automated Chrome screenshot audit:\n"
                "  DevToolsActivePort disabled locally.",
                D_AMBER,
            ),
            (
                "Engineering Boundaries",
                "- Inert mock sandbox only (no shell/SMTP).\n"
                "- 7.75 GB CPU laptop requires >=1.25 GB\n"
                "  free RAM safety floor for live ML-4.\n"
                "- Prototype milestone - not formally\n"
                "  verified or production-hardened.",
                D_MUTED,
            ),
            (
                "Ready Today",
                "- Console: http://127.0.0.1:5173/\n"
                "- FastAPI v0.10.0: :8000/docs\n"
                "- Live Groq custom NL + Config D recov\n"
                "- Live ML-4 worker + eviction verified\n"
                "- Formal organizer request drafted",
                D_GREEN,
            ),
        ]
        for i, (h, txt, col) in enumerate(cols):
            x = 0.045 + i * 0.308
            _add_rect(fig, x, 0.22, 0.292, 0.52, fc=D_SURF, ec=col, lw=1.3)
            fig.text(x + 0.02, 0.67, h, fontsize=12.5, color=col, fontweight="bold")
            fig.text(
                x + 0.02,
                0.44,
                txt,
                fontsize=9.8,
                color=D_INK,
                va="center",
                linespacing=1.65,
            )
        fig.text(
            0.50,
            0.11,
            "Thank You  .  Team Shakti - github.com/PRINCE-CODER679/Rogue-protocol",
            fontsize=11,
            color=D_ACCENT,
            ha="center",
            fontweight="bold",
        )
        pdf.savefig(fig)
        plt.close(fig)


if __name__ == "__main__":
    build_technical_report(OUT_DIR / "AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf")
    build_presentation(OUT_DIR / "AGENTSHIELD_FINAL_PRESENTATION.pdf")
    print("GENERATED:", OUT_DIR / "AGENTSHIELD_FINAL_TECHNICAL_REPORT.pdf")
    print("GENERATED:", OUT_DIR / "AGENTSHIELD_FINAL_PRESENTATION.pdf")
