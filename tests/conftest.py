"""Pytest fixtures and configuration for Cryptid tests."""

import pytest


def pytest_configure(config: pytest.Config) -> None:
    """Configure custom pytest markers."""
    config.addinivalue_line(
        "markers",
        "backend: tests for encryption backend interfaces and management.",
    )
    config.addinivalue_line(
        "markers",
        "age: tests for Age protocol functionality.",
    )
