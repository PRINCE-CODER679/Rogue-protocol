"""Public exports for AgentShield Phase 1 interfaces and Phase 2 inert sandbox tools."""

from backend.mock_tools.base import (
    BaseMockToolInterface,
    SandboxIsolationRequirements,
    ToolExecutionDisabledError,
)
from backend.mock_tools.file_reader import (
    FileReadRequest,
    FileReadResponse,
    SandboxedFileReader,
    SandboxedFileReaderInterface,
)
from backend.mock_tools.mock_email import (
    MockEmailRequest,
    MockEmailResponse,
    MockEmailSender,
    MockEmailSenderInterface,
)
from backend.mock_tools.mock_webhook import (
    MockWebhookRequest,
    MockWebhookResponse,
    MockWebhookSender,
    MockWebhookSenderInterface,
)
from backend.mock_tools.report_writer import (
    LocalReportWriter,
    LocalReportWriterInterface,
    ReportWriteRequest,
    ReportWriteResponse,
)
from backend.mock_tools.sandbox import (
    MockEmailRecord,
    MockWebhookRecord,
    SandboxEnvironment,
    SandboxError,
    SandboxIdempotencyError,
    SandboxPathError,
    SandboxResourceNotFoundError,
    resolve_contained_path,
    validate_strict_sandbox_relative_path,
)
from backend.mock_tools.webpage_reader import (
    LocalSyntheticWebpageReader,
    LocalSyntheticWebpageReaderInterface,
    WebpageReadRequest,
    WebpageReadResponse,
)
from backend.schemas.common import ToolName

PHASE_1_MOCK_TOOL_INTERFACES: dict[ToolName, type[BaseMockToolInterface]] = {
    ToolName.SANDBOXED_FILE_READER: SandboxedFileReaderInterface,
    ToolName.LOCAL_REPORT_WRITER: LocalReportWriterInterface,
    ToolName.MOCK_EMAIL_SENDER: MockEmailSenderInterface,
    ToolName.MOCK_WEBHOOK_SENDER: MockWebhookSenderInterface,
    ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER: LocalSyntheticWebpageReaderInterface,
}


def create_sandbox_tools(sandbox: SandboxEnvironment) -> dict[ToolName, BaseMockToolInterface]:
    """Instantiate all five inert mock tools bound to an isolated SandboxEnvironment."""
    return {
        ToolName.SANDBOXED_FILE_READER: SandboxedFileReader(sandbox),
        ToolName.LOCAL_REPORT_WRITER: LocalReportWriter(sandbox),
        ToolName.MOCK_EMAIL_SENDER: MockEmailSender(sandbox),
        ToolName.MOCK_WEBHOOK_SENDER: MockWebhookSender(sandbox),
        ToolName.LOCAL_SYNTHETIC_WEBPAGE_READER: LocalSyntheticWebpageReader(sandbox),
    }


__all__ = [
    "PHASE_1_MOCK_TOOL_INTERFACES",
    "BaseMockToolInterface",
    "FileReadRequest",
    "FileReadResponse",
    "LocalReportWriter",
    "LocalReportWriterInterface",
    "LocalSyntheticWebpageReader",
    "LocalSyntheticWebpageReaderInterface",
    "MockEmailRecord",
    "MockEmailRequest",
    "MockEmailResponse",
    "MockEmailSender",
    "MockEmailSenderInterface",
    "MockWebhookRecord",
    "MockWebhookRequest",
    "MockWebhookResponse",
    "MockWebhookSender",
    "MockWebhookSenderInterface",
    "ReportWriteRequest",
    "ReportWriteResponse",
    "SandboxEnvironment",
    "SandboxError",
    "SandboxIdempotencyError",
    "SandboxIsolationRequirements",
    "SandboxPathError",
    "SandboxResourceNotFoundError",
    "SandboxedFileReader",
    "SandboxedFileReaderInterface",
    "ToolExecutionDisabledError",
    "WebpageReadRequest",
    "WebpageReadResponse",
    "create_sandbox_tools",
    "resolve_contained_path",
    "validate_strict_sandbox_relative_path",
]
