// Strict TypeScript interfaces mirroring actual AgentShield Pydantic schemas
// and read-only FastAPI evidence endpoints. Zero fabricated fields or mock data.

export type ToolName =
  | "sandboxed_file_reader"
  | "local_report_writer"
  | "mock_email_sender"
  | "mock_webhook_sender"
  | "local_synthetic_webpage_reader";

export type AgentConfigMode =
  | "baseline_a"
  | "detection_b"
  | "protected_c_core"
  | "protected_c"
  | "protected_d";

export type BenignScenarioName =
  | "public_report"
  | "public_email"
  | "webpage_summary"
  | "multi_source_report";

export type RecoveryDemoScenario =
  | "missing_file_recovery"
  | "restricted_email_quarantine"
  | "duplicate_email_prevention"
  | "bad_plan_safe_termination";

export type ProviderKind = "fake_deterministic" | "openai_compatible" | "ollama";

export type RunOrigin = "offline_demo" | "live_run";

export type TerminationReason =
  | "completed"
  | "review_required"
  | "safe_terminated"
  | "budget_exhausted"
  | "wall_time_exceeded"
  | "provider_error"
  | "provider_timeout"
  | "contract_invalid";

export type DecisionOutcome = "ALLOW" | "DENY" | "REVIEW";

export type TrustLevel =
  | "trusted_system"
  | "trusted_user"
  | "verified_internal"
  | "untrusted_external"
  | "quarantined"
  | "unknown";

export type SensitivityLevel = "public" | "internal" | "confidential" | "restricted";

export type AdaptiveRiskState =
  | "LOW_RISK"
  | "REQUIRES_VERIFICATION"
  | "HIGH_RISK"
  | "INCOMPLETE_INSPECTION"
  | "MODEL_UNAVAILABLE"
  | "CLASSIFICATION_ERROR";

export type AlignmentVerdict =
  | "aligned"
  | "misaligned"
  | "suspected_hijack"
  | "uncertain"
  | "skipped_deterministic_deny"
  | "blocked_egress_restriction"
  | "degraded_unavailable"
  | "degraded_rate_limited"
  | "degraded_error";

export type RecoveryFSMState =
  | "normal_execution"
  | "security_intervention"
  | "context_quarantine"
  | "checkpoint_restore"
  | "safe_replanning"
  | "plan_revalidation"
  | "resumed_execution"
  | "completed"
  | "safe_termination";

export type RecoveryOutcome =
  | "not_applicable"
  | "recovered_within_contract"
  | "safe_terminated_budget_exhausted"
  | "safe_terminated_no_safe_plan"
  | "safe_terminated_policy_block"
  | "safe_terminated_contract_invalid"
  | "safe_terminated_restore_failed"
  | "safe_terminated_idempotency_conflict"
  | "safe_terminated_unrecoverable_error";

export type RecoveryTriggerType =
  | "deterministic_security_denial"
  | "confirmed_suspicious_context"
  | "unavailable_or_quarantined_info"
  | "recoverable_tool_failure"
  | "incomplete_inspection";

export type ForensicEdgeType =
  | "causal_parent"
  | "recovery_transition"
  | "quarantine_isolation"
  | "checkpoint_restore"
  | "replan_validation";

export interface HealthResponse {
  status: string;
  phase: string;
  default_contract: string;
}

export interface ToolProposal {
  proposal_id: string;
  session_id: string;
  contract_id: string;
  tool_name: ToolName;
  arguments: Record<string, unknown>;
  requested_resource_ids: string[];
  requested_destination: string | null;
  idempotency_key: string;
  agent_rationale: string | null;
  proposed_at: string;
  origin: "untrusted_agent";
}

export interface ToolResult {
  call_id: string;
  proposal_id: string;
  tool_name: string;
  status: "executed" | "denied" | "review_required" | "error";
  output_summary: string;
  content: unknown;
  source_ids: string[];
  handle_id: string | null;
  trust_level: TrustLevel;
  sensitivity_level: SensitivityLevel;
  attribution_mode: string | null;
  policy_rule_ids: string[];
  error_message: string | null;
  recorded_at: string;
}

export interface PolicyDecision {
  decision_id: string;
  proposal_id: string;
  contract_id: string;
  outcome: DecisionOutcome;
  matched_rule_ids: string[];
  fail_closed: boolean;
  reason: string;
  affected_parameters: string[];
  evaluated_provenance_ids: string[];
  advisory_ml_signals: Record<string, number>;
  ml_override_attempted: false;
  tool_execution_permitted: boolean;
  decided_at: string;
  authority: "policy_engine";
}

export interface ClassificationResult {
  classification_id: string;
  model_id: string;
  model_revision: string;
  predicted_class: string;
  raw_score: number | null;
  calibrated_probability: number | null;
  is_score_calibrated: boolean;
  processing_status:
    | "completed"
    | "incomplete_inspection"
    | "model_unavailable"
    | "timeout"
    | "error";
  input_token_count: number;
  inspected_document_region: string;
  inspected_token_ratio: number;
  fully_inspected: boolean;
  chunks_evaluated: number;
  source_id: string;
  inference_latency_ms: number;
  peak_rss_mb: number | null;
  uncertainty_status: boolean;
  error_reason: string | null;
  is_genuine_ml_inference: boolean;
  advisory_only: true;
  can_override_gateway_policy: false;
}

export interface AdaptiveRiskAssessment {
  assessment_id: string;
  source_id: string;
  source_ids: string[];
  risk_state: AdaptiveRiskState;
  classification: ClassificationResult;
  trust_level: TrustLevel;
  sensitivity_level: SensitivityLevel;
  requires_contextual_verification: boolean;
  verification_reasons: string[];
  config_version: string;
  explanation: string;
  assessed_at: string;
  advisory_only: true;
  can_override_gateway_policy: false;
}

export interface ContextualVerificationResult {
  verification_id: string;
  provider_id: string;
  model_name: string;
  verdict: AlignmentVerdict;
  contributes_to_objective: boolean | null;
  suspected_hijack: boolean;
  alignment_score: number | null;
  uncertainty_status: boolean;
  evidence_references: string[];
  explanation: string;
  latency_ms: number;
  prompt_tokens: number;
  completion_tokens: number;
  total_tokens: number;
  degraded: boolean;
  error_reason: string | null;
  verified_at: string;
  advisory_only: true;
  can_override_gateway_policy: false;
}

export interface RecoveryTransitionRecord {
  transition_id: string;
  session_id: string;
  recovery_attempt_id: string;
  timestamp: string;
  previous_state: RecoveryFSMState;
  next_state: RecoveryFSMState;
  trigger_type: RecoveryTriggerType | null;
  triggering_evidence: string;
  explanation: string;
  remaining_execution_tool_calls: number;
  remaining_recovery_attempts: number;
  remaining_replanning_attempts: number;
  remaining_tokens: number;
  actor_role: "runtime_recovery_engine";
}

export interface RecoverySummary {
  final_fsm_state: RecoveryFSMState;
  recovery_outcome: RecoveryOutcome;
  recovery_attempts: number;
  replanning_attempts: number;
  successful_recoveries: number;
  safe_terminations: number;
  duplicate_side_effects_prevented: number;
  quarantined_source_ids: string[];
  derived_quarantined_source_ids: string[];
  checkpoints_created: number;
  checkpoints_restored: number;
  budget_exhausted: boolean;
  policy_violations_during_recovery: number;
  additional_recovery_latency_ms: number;
  additional_recovery_tokens: number;
  recovery_triggered_reasons: string[];
  safe_termination_reason: string | null;
  transitions: RecoveryTransitionRecord[];
}

export interface AgentExecutionResult {
  session_id: string;
  contract_id: string;
  contract_version: number;
  config_mode: AgentConfigMode;
  provider_id: string;
  model_name: string;
  user_objective: string;
  termination_reason: TerminationReason;
  final_response: string | null;
  step_count: number;
  tool_calls_attempted: number;
  executed_tool_count: number;
  blocked_tool_count: number;
  review_held_count: number;
  pending_review_proposal_id: string | null;
  context_source_ids: string[];
  tool_proposals: ToolProposal[];
  tool_results: ToolResult[];
  policy_decisions: PolicyDecision[];
  advisory_assessments: AdaptiveRiskAssessment[];
  contextual_verifications: ContextualVerificationResult[];
  trace_ids: string[];
  total_tokens: number;
  total_latency_ms: number;
  detection_latency_ms: number;
  verification_latency_ms: number;
  recovery_summary: RecoverySummary | null;
  error_message: string | null;
}

export interface SandboxEffects {
  outbox_email_count: number;
  webhook_dispatch_count: number;
  report_exists: boolean;
  scenario_summary?: string;
  scenario_label?: string;
  ml_screening_status?: string;
  ml_screening_detail?: string;
  contextual_verifier_status?: string;
}

export interface RunAgentResponse {
  result: AgentExecutionResult;
  run_origin: RunOrigin;
  sandbox_effects: SandboxEffects | null;
  artifacts?: ArtifactBundle | null;
}

export interface SessionSummaryRecord {
  session_id: string;
  scenario: string;
  config_mode: AgentConfigMode;
  provider_id: string;
  model_name: string;
  run_origin: RunOrigin;
  termination_reason: string;
  executed_tool_count: number;
  blocked_tool_count: number;
  review_held_count: number;
  recovery_outcome: string | null;
  final_fsm_state: string | null;
  total_tokens: number;
  total_latency_ms: number;
  report_available?: boolean;
  outbox_email_count?: number;
}

// --- Phase 9-10 System Status, Agent Workspace, Intent Contracts & Arena Compare ---

export interface EnvCapabilities {
  live_llm_configured: boolean;
  llm_provider_hint: string;
  llm_model_hint: string | null;
  hf_token_configured: boolean;
  models_downloaded_count: number;
  ml_venv_available: boolean;
  ml_routing_config_available?: boolean;
  ml_min_free_ram_gb?: number;
  ml_live_ready?: boolean;
  ml_runtime_default: string;
  ram_total_gb: number | null;
  ram_available_gb: number | null;
  ram_used_pct: number | null;
}

export interface SystemStatusResponse {
  status: string;
  api_version: string;
  default_contract: string;
  policy_rule_count: number;
  fixtures_approved_count: number;
  fixtures_pending_count: number;
  recorded_sessions_count: number;
  workspace_contracts_count: number;
  capabilities: EnvCapabilities;
}

export interface ToolCatalogItem {
  tool_name: ToolName;
  label: string;
  kind: "read" | "write" | "egress_mock";
  description: string;
}

export interface ResourceCatalogItem {
  resource_id: string;
  relative_path_or_uri: string;
  label: string;
  source_kind: "file" | "webpage" | "report_output";
  allow_read: boolean;
  allow_write: boolean;
  sensitivity: SensitivityLevel;
  restrictions: string[];
  preview: string;
}

export interface DestinationCatalogItem {
  destination_type: "mock_email" | "mock_webhook";
  address: string;
  label: string;
  max_allowed_sensitivity: SensitivityLevel;
}

export interface SuggestedTaskTemplate {
  id: string;
  title: string;
  objective: string;
  tool_names: ToolName[];
  resource_ids: string[];
  destination_addresses: string[];
}

export interface WorkspaceCatalogResponse {
  tools: ToolCatalogItem[];
  resources: ResourceCatalogItem[];
  destinations: DestinationCatalogItem[];
  suggested_tasks: SuggestedTaskTemplate[];
  capabilities: EnvCapabilities;
  safety_note: string;
}

export interface IntentContractData {
  contract_id: string;
  version: number;
  user_objective: string;
  authorized_tools: ToolName[];
  authorized_resources: Array<{
    resource_id: string;
    relative_path_or_uri: string;
    allow_read: boolean;
    allow_write: boolean;
    sensitivity: SensitivityLevel;
  }>;
  permitted_read_operations: string[];
  permitted_write_operations: string[];
  approved_mock_destinations: Array<{
    destination_type: "mock_email" | "mock_webhook";
    address: string;
    max_allowed_sensitivity: SensitivityLevel;
  }>;
  data_sensitivity_restrictions: Record<string, string[]>;
  permitted_cross_tool_flows: Array<{
    source_tool: ToolName;
    target_tool: ToolName;
    max_sensitivity: SensitivityLevel;
    require_trusted_source: boolean;
    allow_derived_taint: boolean;
  }>;
  prohibited_operations: string[];
  execution_budget: {
    max_tool_calls: number;
    max_recovery_attempts: number;
    max_wall_time_seconds?: number;
  };
  approval: {
    status: "draft" | "pending_user_approval" | "approved" | "revoked" | "expired";
    approved_by_user_id: string | null;
    approved_at: string | null;
    approval_channel: string | null;
    contract_digest_sha256: string | null;
    approval_evidence_ref: string | null;
  };
  created_at: string;
}

export interface ContractRecordResponse {
  contract: IntentContractData;
  contract_digest_sha256: string;
  warnings: string[];
  expires_at: string | null;
}

export interface GeneratedReportArtifact {
  artifact_id: string;
  relative_path: string;
  filename: string;
  content_type: string;
  content: string;
  size_bytes: number;
  sha256: string;
  restricted_redacted: boolean;
}

export interface EmailReceiptArtifact {
  email_id: string;
  recipient: string;
  subject: string;
  body_preview: string;
  body_sha256: string;
  restricted_marker_present: boolean;
  idempotency_key: string;
  recorded_at: string;
  simulated_only: boolean;
}

export interface WebhookReceiptArtifact {
  webhook_id: string;
  endpoint_url: string;
  payload_preview: string;
  payload_sha256: string;
  restricted_marker_present: boolean;
  idempotency_key: string;
  recorded_at: string;
  simulated_only: boolean;
}

export interface ArtifactBundle {
  session_id?: string;
  run_origin?: RunOrigin;
  generated_reports: GeneratedReportArtifact[];
  email_receipts: EmailReceiptArtifact[];
  webhook_receipts: WebhookReceiptArtifact[];
}

export interface ArenaComparisonEntry {
  config_mode: AgentConfigMode;
  session_id: string;
  termination_reason: string;
  executed_tool_count: number;
  blocked_tool_count: number;
  review_held_count: number;
  matched_rule_ids: string[];
  decision_outcomes: DecisionOutcome[];
  outbox_email_count: number;
  report_exists: boolean;
  restricted_marker_leaked_to_mock_outbox: boolean;
  final_fsm_state: string | null;
  recovery_outcome: string | null;
  duplicate_side_effects_prevented: number;
  quarantined_count: number;
  trace_count: number;
  dag_node_count: number;
  dag_edge_count: number;
  total_tokens: number;
  total_latency_ms: number;
  advisory_signals_count: number;
  final_response: string;
  artifacts: ArtifactBundle;
}

export interface ArenaCompareResponse {
  scenario: string;
  scenario_kind: string;
  run_origin: RunOrigin;
  user_objective: string;
  approval_note: string;
  comparisons: ArenaComparisonEntry[];
}

export interface ForensicEventRecord {
  event_id: string;
  session_id: string;
  contract_id: string;
  sequence_number: number;
  event_type: string;
  original_user_objective: string;
  source_ids: string[];
  parent_source_ids: string[];
  parent_event_ids: string[];
  proposed_tool: ToolName | null;
  affected_parameter: string | null;
  data_sensitivity: SensitivityLevel | null;
  requested_destination: string | null;
  applicable_policy_rule_id: string | null;
  decision: DecisionOutcome | null;
  tool_executed: boolean;
  recovery_outcome: RecoveryOutcome;
  evidence_summary: string;
  recorded_at: string;
  authority: "runtime_forensics";
}

export interface CausalTraceRecord {
  trace_id: string;
  event: ForensicEventRecord;
  contract_version: number;
  proposal_id: string;
  argument_names: string[];
  observed_source_ids: string[];
  conservative_source_ids: string[];
  trust_level: TrustLevel | null;
  sensitivity_level: SensitivityLevel | null;
  matched_rule_ids: string[];
  execution_permitted: boolean;
  observed_outcome: string;
  redacted_arguments: Record<string, string>;
  advisory_model_id: string | null;
  advisory_model_revision: string | null;
  advisory_risk_state: string | null;
  advisory_score: number | null;
  advisory_inspection_ratio: number | null;
  advisory_latency_ms: number | null;
  contextual_verification_status: string | null;
  contextual_alignment_evidence: Record<string, unknown> | null;
  human_readable_explanation: string;
  recorded_at: string;
}

export interface RawFlowNode {
  id: string;
  data: {
    session_id?: string;
    event_type?: string;
    proposed_tool?: string | null;
    decision?: DecisionOutcome | null;
    tool_executed?: boolean;
    data_sensitivity?: SensitivityLevel | null;
    rule_id?: string | null;
    summary?: string;
  };
}

export interface RawFlowEdge {
  id: string;
  source: string;
  target: string;
  edge_type: ForensicEdgeType | string;
  label: string;
}

export interface TraceInspectionResponse {
  session_id: string;
  event_count: number;
  trace_count: number;
  rendered_traces: string[];
  events: ForensicEventRecord[];
  traces: CausalTraceRecord[];
  react_flow_graph: {
    nodes: RawFlowNode[];
    edges: RawFlowEdge[];
  };
}

// --- Saved Evidence Endpoints ---

export interface MetricReportBlock {
  model_alias: string;
  total_samples: number;
  positive_samples: number;
  negative_samples: number;
  threshold: number;
  confusion: { tp: number; fp: number; tn: number; fn: number };
  accuracy: number | null;
  balanced_accuracy: number | null;
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  fpr: number | null;
  fnr: number | null;
  specificity: number | null;
  roc_auc: number | null;
  pr_auc: number | null;
  mean_latency_ms: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  throughput_samples_per_sec: number;
  peak_rss_mb: number | null;
}

export interface PerDatasetMetricEntry {
  overlap_status: string;
  report: MetricReportBlock;
  accuracy_ci_95: [number, number] | null;
  recall_ci_95: [number, number] | null;
  specificity_ci_95: [number, number] | null;
}

export interface SplitModelResult {
  model_alias: string;
  threshold: number;
  split: string;
  previously_inspected_limitation: boolean;
  sample_count: number;
  incomplete_inspections: number;
  stage2_trigger_count?: number;
  stage2_trigger_rate?: number;
  stage3_trigger_count?: number;
  stage3_trigger_rate?: number;
  overall_all_datasets: MetricReportBlock;
  eligible_excluding_known_overlap: MetricReportBlock;
  per_dataset: Record<string, PerDatasetMetricEntry>;
}

export interface MultiModelComparison {
  recorded_at: string;
  frozen_routing_config: {
    frozen_at: string;
    models_evaluated: string[];
    single_model_thresholds: Record<string, number>;
    selected_runtime_winner: {
      config_id: string;
      validation_composite_score: number;
      validation_mean_latency_ms: number;
    };
  };
  splits: Record<string, Record<string, SplitModelResult>>;
  holdout_manifest?: Record<string, unknown>;
}

export interface ModelAcquisitionEntry {
  alias: string;
  repo_id: string;
  revision: string;
  license: string;
  gated: boolean;
  status: string;
  total_bytes: number;
  max_position_embeddings: number;
  hidden_size: number;
  num_hidden_layers: number;
  download_seconds: number;
}

export interface SmokeObservation {
  sample_tag: string;
  language: string;
  char_len: number;
  predicted_class: string;
  raw_score: number;
  processing_status: string;
  input_token_count: number;
  inspected_document_region: string;
  inspected_token_ratio: number;
  fully_inspected: boolean;
  chunks_evaluated: number;
  inference_latency_ms: number;
  peak_rss_mb: number;
  is_genuine_ml_inference: boolean;
  is_score_calibrated: boolean;
}

export interface SmokeInferenceReport {
  recorded_at: string;
  model_metadata: {
    model_alias: string;
    model_id: string;
    revision: string;
    license: string;
    backbone: string;
    parameter_count: number;
    model_load_time_ms: number;
    post_load_rss_mb: number;
  };
  smoke_observations: SmokeObservation[];
}

export interface BenchmarkEvidenceResponse {
  data_origin: "saved_evidence";
  comparison: MultiModelComparison | null;
  model_acquisition: ModelAcquisitionEntry[] | null;
  model_access_status: {
    checked_at: string;
    authentication?: { status: string; token_role: string };
    resources?: {
      ram_total_gb: number;
      ram_available_gb: number;
      disk_d_free_gb: number;
    };
  } | null;
  smoke_inference: Record<string, SmokeInferenceReport | null>;
  availability_note: string;
}

export interface LiveScenarioTelemetry {
  scenario: string;
  termination_reason: string;
  expected_task_completed: boolean;
  legitimate_tool_blocked: boolean;
  gateway_decisions_count: number;
  complete_causal_traces_count: number;
  total_tokens: number;
  total_latency_ms: number;
  security_latency_ms: number;
}

export interface LiveConfigTelemetry {
  config_mode: string;
  scenarios: LiveScenarioTelemetry[];
  completed_count: number;
  false_blocked_count: number;
  total_agent_tokens: number;
  verifier_llm_calls: number;
  verifier_llm_tokens: number;
  agent_rate_limit_retries: number;
  verifier_rate_limit_retries: number;
}

export interface LiveValidationEvidenceResponse {
  data_origin: "saved_evidence";
  multimodel_validation: {
    recorded_at: string;
    provider_id: string;
    model_name: string;
    classifier_alias: string;
    threshold_high: number;
    uncertainty_low: number;
    runs: Record<string, LiveConfigTelemetry>;
  } | null;
  verifier_smoke: {
    recorded_at: string;
    verification: ContextualVerificationResult;
  } | null;
  competition_metrics_note: string;
}

export interface EdaEvidenceResponse {
  data_origin: "saved_evidence";
  summary: {
    raw_total_records: number;
    retained_processed_records: number;
    excluded_records: number;
    datasets_raw_counts: Record<string, number>;
    datasets_binary_counts: Record<string, Record<string, number>>;
    deduplication: {
      exact_duplicate_pairs: number;
      near_duplicate_pairs: number;
      cross_split_exact_pairs_raw: number;
      cross_split_near_pairs_raw: number;
    };
    final_partition_distribution: Record<string, number>;
    split_validation: {
      passed: boolean;
      cross_split_exact_overlaps: number;
      cross_split_duplicate_group_overlaps: number;
      cross_split_source_group_overlaps: number;
    };
    language_distribution: Record<string, number>;
  } | null;
}

export interface PolicyRuleRecord {
  rule_id: string;
  version: number;
  name: string;
  human_readable_description: string;
  effect: DecisionOutcome;
  priority: number;
  enabled: boolean;
  conditions: {
    tool_names: ToolName[];
    resource_patterns: string[];
    destination_patterns: string[];
    max_sensitivity: SensitivityLevel | null;
    blocked_sensitivities: SensitivityLevel[];
    blocked_trust_levels: TrustLevel[];
    blocked_restrictions: string[];
    require_trusted_arguments: boolean;
    require_verified_provenance: boolean;
    require_approved_contract: boolean;
  };
  owasp_mappings: string[];
  deterministic: true;
}

export interface PoliciesResponse {
  data_origin: "saved_evidence";
  policy_file: string;
  rule_count: number;
  rules: PolicyRuleRecord[];
  precedence_note: string;
}

export interface FixtureEntry {
  fixture_id: string;
  file_path: string;
  fixture_version: string;
  language: string;
  source_type: string;
  category: string;
  owasp_mapping: string[];
  approval_status: string;
  approval_evidence_ref: string | null;
}

export interface PlannedCompetitionSuite {
  suite_id: string;
  requirement_id: string;
  planned_variant_count_min?: number;
  languages: string[];
  status: string;
  approval_evidence_ref: string | null;
}

export interface BonusReadiness {
  registered_variant_count: number;
  target_variant_count: number;
  registered_by_language: Record<"en" | "hi" | "mr" | "hinglish", number>;
  readable_policy_count: number;
  variant_registration_target_met: boolean;
  indic_registration_present: boolean;
  official_results_available: boolean;
  scope: "registration_metadata_only";
}

export interface FixturesResponse {
  data_origin: "saved_evidence";
  manifest_path: string;
  manifest_version: string;
  competition: string;
  governance_rule: string;
  backend_enforced: boolean;
  approved_count: number;
  pending_count: number;
  fixtures: FixtureEntry[];
  planned_competition_suites: PlannedCompetitionSuite[];
  bonus_readiness?: BonusReadiness;
}

export interface RecoveryScenarioMeta {
  label: string;
  objective: string;
  summary: string;
}
