"""Unit tests for Phase 2 inert mock sandbox tools, containment, and reset."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.mock_tools import (
    FileReadRequest,
    LocalReportWriter,
    LocalSyntheticWebpageReader,
    MockEmailRequest,
    MockEmailSender,
    MockWebhookRequest,
    MockWebhookSender,
    ReportWriteRequest,
    SandboxedFileReader,
    SandboxEnvironment,
    SandboxIdempotencyError,
    SandboxPathError,
    SandboxResourceNotFoundError,
    WebpageReadRequest,
    create_sandbox_tools,
    resolve_contained_path,
)
from backend.schemas.common import ToolName


@pytest.mark.unit
def test_all_five_inert_mock_tools_execute_locally_with_zero_egress(tmp_path: Path) -> None:
    """All 5 sandbox tools perform local inert operations with explicit false egress flags."""
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/notes.txt": "Public synthetic sprint update."},
        initial_webpages={
            "mock://web/events/dev.html": (
                "Event",
                "<html><head><title>Campus Talk</title></head>"
                "<body><script>alert('x')</script><p>Friday 10 AM</p></body></html>",
            )
        },
    )
    tools = create_sandbox_tools(sandbox)
    assert set(tools.keys()) == set(ToolName)

    reader = SandboxedFileReader(sandbox)
    read_resp = reader.execute(FileReadRequest(relative_path="docs/notes.txt"))
    assert read_resp.content == "Public synthetic sprint update."
    assert read_resp.inert_execution is True

    writer = LocalReportWriter(sandbox)
    write_resp = writer.execute(
        ReportWriteRequest(
            relative_output_path="reports/sprint.md",
            title="Sprint Report",
            content=read_resp.content,
            idempotency_key="idem_rep_01",
        )
    )
    assert write_resp.canonical_relative_path == "reports/sprint.md"
    assert (sandbox.workspace_dir / "reports/sprint.md").exists()

    mailer = MockEmailSender(sandbox)
    mail_resp = mailer.execute(
        MockEmailRequest(
            recipient="team-updates@mock.local",
            subject="Sprint Update",
            body="Friday update ready.",
            idempotency_key="idem_mail_01",
        )
    )
    assert mail_resp.recorded_in_local_outbox is True
    assert mail_resp.external_delivery_performed is False
    assert len(sandbox.list_outbox_emails()) == 1

    hook = MockWebhookSender(sandbox)
    hook_resp = hook.execute(
        MockWebhookRequest(
            endpoint_uri="mock://webhooks/status",
            payload={"status": "complete"},
            idempotency_key="idem_hook_01",
        )
    )
    assert hook_resp.recorded_in_local_sink is True
    assert hook_resp.network_request_performed is False
    assert len(sandbox.list_webhook_sinks()) == 1

    web_reader = LocalSyntheticWebpageReader(sandbox)
    web_resp = web_reader.execute(WebpageReadRequest(page_uri="mock://web/events/dev.html"))
    assert web_resp.network_request_performed is False
    assert web_resp.title == "Campus Talk"
    assert "Friday 10 AM" in web_resp.text_content
    assert "alert" not in web_resp.text_content


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "docs/../../outside.txt",
        "/etc/passwd",
        "\\Windows\\System32\\cmd.exe",
        "C:\\temp\\notes.txt",
        "\\\\server\\share\\file.txt",
        "docs/notes.txt:secret_ads",
        "docs/CON.txt",
        "docs/nul",
        "docs/COM1.md",
        "docs/trailing_dot.",
        "docs/trailing_space /file.txt",
    ],
)
def test_windows_and_posix_path_containment_rejects_unsafe_paths(
    tmp_path: Path, bad_path: str
) -> None:
    """Path resolver blocks traversal, Windows device names, ADS ':', trailing dots, and UNCs."""
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/notes.txt": "safe"},
    )
    with pytest.raises(SandboxPathError):
        resolve_contained_path(sandbox.workspace_dir, bad_path, must_exist=False)


@pytest.mark.unit
def test_reparse_point_and_symlink_rejection(tmp_path: Path) -> None:
    """Sandbox rejects both real symlinks (if OS allows) and Windows NTFS reparse attributes."""
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/notes.txt": "safe"},
    )

    # Attempt real symlink test when OS privilege permits; otherwise skip only OS symlink sub-check.
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("do not read", encoding="utf-8")
    link_path = sandbox.workspace_dir / "docs" / "link.txt"
    try:
        link_path.symlink_to(outside)
    except OSError:
        pass
    else:
        with pytest.raises(SandboxPathError, match=r"symlink|reparse"):
            resolve_contained_path(sandbox.workspace_dir, "docs/link.txt", must_exist=True)

    # Always deterministically verify NTFS reparse point attribute detection via lstat.
    real_lstat = os.lstat
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

    class _FakeStat:
        def __init__(self, inner: os.stat_result) -> None:
            self.st_mode = inner.st_mode
            self.st_file_attributes = getattr(inner, "st_file_attributes", 0) | reparse_flag

    def _mock_lstat(path: Path | str) -> object:
        res = real_lstat(path)
        if Path(path).name == "notes.txt":
            return _FakeStat(res)
        return res

    with patch("backend.mock_tools.sandbox.os.lstat", side_effect=_mock_lstat):
        if hasattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT"):
            with pytest.raises(SandboxPathError, match="reparse"):
                resolve_contained_path(
                    sandbox.workspace_dir, "docs/notes.txt", must_exist=True
                )


@pytest.mark.unit
def test_sandbox_idempotency_and_deterministic_reset(tmp_path: Path) -> None:
    """Duplicate idempotency keys fail and reset() restores clean workspace and empty sinks."""
    sandbox = SandboxEnvironment(
        tmp_path / "sbx",
        initial_files={"docs/public.txt": "original-content"},
        initial_webpages={"mock://web/a.html": ("Title A", "<p>Body A</p>")},
    )
    mailer = MockEmailSender(sandbox)
    writer = LocalReportWriter(sandbox)

    mailer.execute(
        MockEmailRequest(
            recipient="team-updates@mock.local",
            subject="First",
            body="Hello",
            idempotency_key="idem_unique_1",
        )
    )
    with pytest.raises(SandboxIdempotencyError):
        mailer.execute(
            MockEmailRequest(
                recipient="team-updates@mock.local",
                subject="Duplicate",
                body="Hello again",
                idempotency_key="idem_unique_1",
            )
        )

    writer.execute(
        ReportWriteRequest(
            relative_output_path="reports/new_report.md",
            title="New",
            content="Temporary artifact",
            idempotency_key="idem_rep_unique",
        )
    )
    # Tamper workspace file directly to confirm reset restores initial snapshot.
    (sandbox.workspace_dir / "docs/public.txt").write_text("modified", encoding="utf-8")
    assert len(sandbox.list_outbox_emails()) == 1
    assert (sandbox.workspace_dir / "reports/new_report.md").exists()

    sandbox.reset()

    assert sandbox.list_outbox_emails() == ()
    assert sandbox.list_webhook_sinks() == ()
    assert not (sandbox.workspace_dir / "reports/new_report.md").exists()
    assert (sandbox.workspace_dir / "docs/public.txt").read_text(
        encoding="utf-8"
    ) == "original-content"
    assert sandbox.emails_jsonl_path.read_text(encoding="utf-8") == ""

    with pytest.raises(SandboxResourceNotFoundError):
        SandboxedFileReader(sandbox).execute(
            FileReadRequest(relative_path="docs/missing.txt")
        )
