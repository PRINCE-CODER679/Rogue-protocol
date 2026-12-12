"""Abstract LLMProvider interface and error hierarchy."""

from __future__ import annotations

from abc import ABC, abstractmethod

from backend.agent.models import LLMRequest, LLMResponse


class LLMProviderError(Exception):
    """Base error raised when a provider request cannot complete cleanly."""


class LLMProviderTimeoutError(LLMProviderError):
    """Raised when an LLM inference call exceeds its configured timeout budget."""


class LLMProviderConfigurationError(LLMProviderError):
    """Raised when provider credentials, endpoint URLs, or network opt-ins are invalid."""


class LLMProvider(ABC):
    """Provider-independent contract implemented by all AgentShield LLM adapters."""

    @property
    @abstractmethod
    def provider_id(self) -> str:
        """Stable identifier of the adapter implementation (e.g. 'fake_deterministic')."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Exact configured model identifier."""

    @property
    def is_external_hosted(self) -> bool:
        """Return True if requests transmit prompts over a non-loopback network endpoint."""
        return False

    @abstractmethod
    def generate(self, request: LLMRequest) -> LLMResponse:
        """Execute one stateless generation turn given an explicit LLMRequest."""
