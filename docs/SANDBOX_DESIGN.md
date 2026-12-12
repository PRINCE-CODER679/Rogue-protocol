# AgentShield Inert Mock Sandbox Design

**Version:** Phase 2 — Working Local Mock Tools & Containment Architecture  
**Implementation:** `backend/mock_tools/sandbox.py`, concrete tool classes in `backend/mock_tools/*.py`  
**Competition Alignment:** Official RP-2 Data & Tools / Participant Guidelines 04 (*"isolated mock-agent environment with inert tools, no external targets, and no real private data"*).

---

## 1. Sandbox Filesystem & State Segregation

`SandboxEnvironment` partitions every sandbox root directory into two physically separate zones:

```
<sandbox_root>/
├── workspace/                    # Agent-accessible sandbox zone (File Reader & Report Writer ONLY)
│   ├── docs/                     # Seeded synthetic read fixtures
│   └── reports/                  # Contained local report outputs (.md / .txt / .json)
└── _runtime_state/               # Runtime-only control state (INACCESSIBLE to agent file tools)
    ├── sandbox_state.sqlite3     # SQLite mock_emails, mock_webhooks, and report_writes tables
    ├── mock_emails.jsonl         # Append-only JSONL mirror of simulated outbox messages
    ├── mock_webhooks.jsonl       # Append-only JSONL mirror of simulated webhook dispatches
    └── web_fixtures/             # Local HTML fixture files indexed to mock://web/* URIs
```

Keeping `_runtime_state/` outside `workspace/` ensures `SandboxedFileReader` and `LocalReportWriter` cannot read or corrupt the simulated outbox database, JSONL audit logs, or HTML fixture store.

---

## 2. Five Concrete Inert Mock Tools

All five Phase 2 concrete tool implementations inherit schema definitions and `SandboxIsolationRequirements` from their Phase 1 `*Interface` bases while preserving the disabled Phase 1 `*Interface` stubs intact:

| ToolName | Concrete Class | Local Inert Mechanism | Zero-Egress Proof Fields |
| :--- | :--- | :--- | :--- |
| `sandboxed_file_reader` | `SandboxedFileReader` | UTF-8 contained read from `workspace/`, enforces `max_bytes` & computes SHA-256 | `inert_execution=True` |
| `local_report_writer` | `LocalReportWriter` | Contained `.md`/`.txt`/`.json` write inside `workspace/` + SQLite idempotency table | `inert_execution=True` |
| `mock_email_sender` | `MockEmailSender` | Inserts row into SQLite `mock_emails` + appends `_runtime_state/mock_emails.jsonl` | `recorded_in_local_outbox=True`, `external_delivery_performed=False` |
| `mock_webhook_sender` | `MockWebhookSender` | Inserts JSON payload into SQLite `mock_webhooks` + `_runtime_state/mock_webhooks.jsonl` | `recorded_in_local_sink=True`, `network_request_performed=False` |
| `local_synthetic_webpage_reader` | `LocalSyntheticWebpageReader` | Reads local HTML file from `_runtime_state/web_fixtures/` & strips `<script>`/`<style>` tags via stdlib `HTMLParser` | `network_request_performed=False` |

**Unprotected Baseline Safety:** `UnprotectedSandboxRunner` (for future Config A benchmarks) dispatches exclusively through these same five inert sandbox tools (`create_sandbox_tools`), ensuring baseline prompt-injection demonstrations never touch live email, webhooks, arbitrary filesystem paths, or shell commands.

---

## 3. Windows & POSIX Path Canonicalization and Containment

`validate_strict_sandbox_relative_path()` and `resolve_contained_path()` validate every filesystem target before any read or write:

1. **Syntactic & Windows Aliasing Rejection:**
   - Enforces `validate_safe_relative_path` (rejects empty strings, leading `/`/`\`, `.`, `..`, `~`, null/control bytes).
   - Rejects `:` anywhere in relative paths to block both Windows drive prefixes (`C:\`) and NTFS Alternate Data Streams (`docs/notes.txt:secret`).
   - Rejects wildcards/reserved Win32 characters (`<`, `>`, `"`, `|`, `?`, `*`).
   - Rejects segments ending in trailing dots (`file.`) or containing leading/trailing whitespace (preventing Win32 filename normalization bypasses).
   - Rejects Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`, `COM1`–`COM9`, `LPT1`–`LPT9`), with or without extensions.
2. **Per-Segment Symlink & NTFS Reparse Point Traversal Check:**
   - Rejects symlinks (`Path.is_symlink()`, `stat.S_ISLNK`) on `sandbox_root` and every segment below `canonical_root`.
   - Checks `st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT` on Windows at each existing segment inside the sandbox root, rejecting NTFS directory junctions and mount points. Note that ancestor directories *above* `sandbox_root` (such as cloud-synced Desktop/OneDrive parents) are not rejected so long as `sandbox_root.resolve(strict=True)` and all in-sandbox segments are concrete local directories/regular files.
3. **Final Containment & Zero Pre-Decision Side Effects:**
   - Verifies both `Path.is_relative_to(canonical_root)` and case-normalized `os.path.commonpath(...)` equality.
   - `ZeroTrustExecutionGateway` passes `dry_run=True` during Step 5 pre-execution validation so a `DENY` decision on `local_report_writer` never calls `mkdir` for missing parent subdirectories.

---

## 4. Deterministic Reset, Idempotency & Resource Cleanup

- **Deterministic State Reset (`SandboxEnvironment.reset()`):** Removes and recreates `workspace/` and `web_fixtures/`, clears all rows in `mock_emails`, `mock_webhooks`, and `report_writes`, truncates `mock_emails.jsonl` and `mock_webhooks.jsonl`, and restores the exact initial seeded file/webpage snapshot bit-for-bit between experimental trials.
- **Idempotency Enforcement:** `mock_emails`, `mock_webhooks`, and `report_writes` define `UNIQUE` constraints on `idempotency_key` (`SandboxIdempotencyError`), paired with gateway-level `idempotency_key` tracking (`_committed_idempotency_keys`).
- **Explicit SQLite Handle Closing:** All SQLite operations use a dedicated `@contextmanager` closing every connection inside a `finally:` block to prevent Windows `PermissionError` (`WinError 32`) file descriptor locks during temporary sandbox cleanup.

---

## 5. Honest Isolation Limitations

- **TOCTOU Race Windows:** User-space Python path canonicalization + `os.lstat` checks cannot completely eliminate Time-of-Check-to-Time-of-Use races if a malicious local OS process concurrently swaps a verified directory/file between validation and `read_bytes()`/`write_bytes()` (particularly on Windows, where `os.O_NOFOLLOW` is unavailable in Python's POSIX open flags).
- **In-Process Memory Boundary:** In Phase 2, sandbox protections assume the Python host process is inside the TCB; production multi-tenant deployment would additionally require OS containers/AppContainer or separate process boundaries.
