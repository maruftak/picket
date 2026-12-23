"""Reporting. The local model only narrates findings — it never drives actions."""

from .llm import OllamaReporter, build_deterministic_report

__all__ = ["OllamaReporter", "build_deterministic_report"]
