import type {
  AgentConfigMode,
  ArenaCompareResponse,
  ArtifactBundle,
  BenchmarkEvidenceResponse,
  BenignScenarioName,
  ContractRecordResponse,
  EdaEvidenceResponse,
  FixturesResponse,
  HealthResponse,
  LiveValidationEvidenceResponse,
  PoliciesResponse,
  ProviderKind,
  RecoveryDemoScenario,
  RecoveryScenarioMeta,
  RunAgentResponse,
  SessionSummaryRecord,
  SystemStatusResponse,
  TraceInspectionResponse,
  WorkspaceCatalogResponse,
} from "../types/agentshield";

const RAW_API_BASE = (import.meta.env.VITE_API_BASE_URL ?? "").trim().replace(/\/+$/, "");
const API_BASE = RAW_API_BASE || "/api";
const DEFAULT_TIMEOUT_MS = 45_000;

export class ApiError extends Error {
  readonly status: number | null;
  readonly isNetworkError: boolean;

  constructor(message: string, status: number | null = null, isNetworkError = false) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.isNetworkError = isNetworkError;
  }
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = DEFAULT_TIMEOUT_MS,
): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers ?? {}),
      },
    });

    if (!response.ok) {
      let detail = `HTTP ${response.status} ${response.statusText}`;
      try {
        const body = (await response.json()) as { detail?: unknown };
        if (typeof body.detail === "string") {
          detail = body.detail;
        } else if (Array.isArray(body.detail)) {
          detail = body.detail
            .map((item) =>
              typeof item === "object" && item && "msg" in item
                ? String((item as { msg: unknown }).msg)
                : JSON.stringify(item),
            )
            .join("; ");
        }
      } catch {
        // Keep HTTP status message if response body is non-JSON.
      }
      throw new ApiError(detail, response.status, false);
    }

    return (await response.json()) as T;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw new ApiError("Request timed out waiting for the AgentShield API.", null, true);
    }
    throw new ApiError(
      `Cannot reach AgentShield backend at ${API_BASE}.`,
      null,
      true,
    );
  } finally {
    window.clearTimeout(timer);
  }
}

export const apiClient = {
  getHealth: () => requestJson<HealthResponse>("/health", {}, 4000),
  getSystemStatus: () => requestJson<SystemStatusResponse>("/system/status"),
  getWorkspaceCatalog: () => requestJson<WorkspaceCatalogResponse>("/workspace/catalog"),
  listContracts: () =>
    requestJson<{ contracts: ContractRecordResponse[]; count: number }>("/workspace/contracts"),
  draftContract: (payload: {
    user_objective: string;
    tool_names: string[];
    resource_ids: string[];
    destination_addresses: string[];
    max_tool_calls: number;
    max_recovery_attempts: number;
  }) =>
    requestJson<ContractRecordResponse>("/workspace/contracts/draft", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  approveContract: (
    contractId: string,
    payload: {
      approved_by_user_id: string;
      expected_digest_sha256: string;
      expires_minutes: number;
    },
  ) =>
    requestJson<ContractRecordResponse>(
      `/workspace/contracts/${encodeURIComponent(contractId)}/approve`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  executeWorkspaceRun: (payload: {
    contract_id: string;
    config_mode: "detection_b" | "protected_c_core" | "protected_c" | "protected_d";
    provider_kind: "fake_deterministic" | "openai_compatible";
    allow_network: boolean;
    enable_live_ml?: boolean;
  }) =>
    requestJson<RunAgentResponse>(
      "/workspace/runs/execute",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      120_000,
    ),
  getRunArtifacts: (sessionId: string) =>
    requestJson<ArtifactBundle>(`/workspace/runs/${encodeURIComponent(sessionId)}/artifacts`),
  reportDownloadUrl: (sessionId: string) =>
    `${API_BASE}/workspace/runs/${encodeURIComponent(sessionId)}/artifacts/report`,
  compareArena: (payload: { scenario: string; config_modes: AgentConfigMode[] }) =>
    requestJson<ArenaCompareResponse>("/arena/compare", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  listSessions: () => requestJson<SessionSummaryRecord[]>("/sessions"),
  runBenign: (payload: {
    scenario: BenignScenarioName;
    config_mode: AgentConfigMode;
    provider_kind: ProviderKind;
    user_objective?: string;
    session_id?: string;
    allow_network: boolean;
  }) =>
    requestJson<RunAgentResponse>("/runs/benign", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runRecoveryDemo: (payload: { scenario: RecoveryDemoScenario; session_id?: string }) =>
    requestJson<RunAgentResponse>("/runs/recovery-demo", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getRun: (sessionId: string) =>
    requestJson<RunAgentResponse>(`/runs/${encodeURIComponent(sessionId)}`),
  getTraces: (sessionId: string) =>
    requestJson<TraceInspectionResponse>(`/traces/${encodeURIComponent(sessionId)}`),
  getBenchmarks: () => requestJson<BenchmarkEvidenceResponse>("/evidence/benchmarks"),
  getLiveValidation: () =>
    requestJson<LiveValidationEvidenceResponse>("/evidence/live-validation"),
  getEda: () => requestJson<EdaEvidenceResponse>("/evidence/eda"),
  getRecoveryScenarios: () =>
    requestJson<{ scenarios: Record<RecoveryDemoScenario, RecoveryScenarioMeta> }>(
      "/evidence/recovery-scenarios",
    ),
  getPolicies: () => requestJson<PoliciesResponse>("/policies"),
  getFixtures: () => requestJson<FixturesResponse>("/fixtures"),
};
