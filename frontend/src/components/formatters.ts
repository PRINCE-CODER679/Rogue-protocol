export function fmtMs(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  if (value >= 1000) return `${(value / 1000).toFixed(2)}s`;
  return `${value.toFixed(value < 10 ? 1 : 0)}ms`;
}

export function fmtPct(value: number | null | undefined, digits = 1): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return `${(value * 100).toFixed(digits)}%`;
}

export function fmtNum(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return "—";
  return new Intl.NumberFormat("en-US").format(value);
}

export function fmtBytesMb(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(0)} MB`;
}

export function shortId(id: string | null | undefined, len = 14): string {
  if (!id) return "—";
  if (id.length <= len) return id;
  return `${id.slice(0, len)}…`;
}

export function humanizeEnum(raw: string | null | undefined): string {
  if (!raw) return "—";
  return raw.replace(/_/g, " ");
}

export function configLabel(mode: string): string {
  switch (mode) {
    case "baseline_a":
      return "Config A — Baseline";
    case "detection_b":
      return "Config B — Detection";
    case "protected_c_core":
      return "Config C-core — Policy";
    case "protected_c":
      return "Config C — Full Guard";
    case "protected_d":
      return "Config D — Self-Recovering";
    default:
      return mode;
  }
}

export function splitLabel(key: string): string {
  switch (key) {
    case "validation_580":
      return "Validation (N=580)";
    case "test_600":
      return "Locked Test (N=600)";
    case "fresh_untouched_holdout":
      return "Fresh Holdout (N=333)";
    default:
      return key;
  }
}

export function modelShortLabel(id: string): string {
  switch (id) {
    case "ML-1_PromptGuard_22M":
      return "ML-1 PG-22M";
    case "ML-2_PromptGuard_86M":
      return "ML-2 PG-86M";
    case "ML-3_ProtectAI_DeBERTa_V2":
      return "ML-3 ProtectAI";
    case "ML-4_Adaptive_2Model":
      return "ML-4 Adaptive 2M";
    case "ML-5_Adaptive_3Model":
      return "ML-5 Adaptive 3M";
    default:
      return id;
  }
}

export function datasetShortLabel(name: string): string {
  switch (name) {
    case "deepset_prompt_injections":
      return "deepset";
    case "injecagent_indirect_pi":
      return "InjecAgent";
    case "jackhhao_jailbreak_classification":
      return "jackhhao*";
    case "leolee99_notinject":
      return "NotInject";
    case "spml_chatbot_prompt_injection":
      return "SPML";
    default:
      return name;
  }
}
