"""Tests for encryption backend management."""

from pathlib import Path
from typing import Any
from typing import Dict
from typing import Tuple
from typing import Type

import pytest
from pytest import MonkeyPatch

from cryptid.backend import BackendOption
from cryptid.backend import EncryptionBackend
from cryptid.backend import create_backend
from cryptid.backend import register_backends


class FakeBackend:
    """Fake encryption backend for testing."""

    config_options: Tuple[BackendOption, ...] = ()

    def __init__(
        self,
        key: str,
        retries: int,
    ) -> None:
        """Initialize the fake backend."""
        self.key = key
        self.retries = retries

    @classmethod
    def validate_options(
        cls,
        **options: Any,
    ) -> None:
        """Validate fake backend options."""

    def encrypt(
        self,
        source: Path,
        destination: Path,
    ) -> None:
        """Encrypt a file."""
        raise NotImplementedError

    def decrypt(
        self,
        source: Path,
        destination: Path,
    ) -> None:
        """Decrypt a file."""
        raise NotImplementedError


@pytest.mark.backend
def test_register_backend(
    monkeypatch: MonkeyPatch,
) -> None:
    """Register an encryption backend."""
    backends: Dict[str, Type[EncryptionBackend]] = {}

    monkeypatch.setattr(
        "cryptid.backend.BACKENDS",
        backends,
    )

    register_backends({"test": FakeBackend})

    assert backends["test"] is FakeBackend


@pytest.mark.backend
def test_create_backend(
    monkeypatch: MonkeyPatch,
) -> None:
    """Create a backend from its protocol and options."""
    monkeypatch.setattr(
        "cryptid.backend.BACKENDS",
        {"test": FakeBackend},
    )

    backend = create_backend(
        "test",
        {
            "key": "secret",
            "retries": 3,
        },
    )

    assert isinstance(backend, FakeBackend)
    assert backend.key == "secret"
    assert backend.retries == 3


@pytest.mark.backend
def test_create_backend_without_options(
    monkeypatch: MonkeyPatch,
) -> None:
    """Create a backend without required options."""
    monkeypatch.setattr(
        "cryptid.backend.BACKENDS",
        {"test": FakeBackend},
    )

    with pytest.raises(
        TypeError,
        match="missing.*required positional argument",
    ):
        create_backend("test", {})


@pytest.mark.backend
def test_create_backend_rejects_unsupported_protocol(
    monkeypatch: MonkeyPatch,
) -> None:
    """Reject an encryption protocol with no registered backend."""
    monkeypatch.setattr(
        "cryptid.backend.BACKENDS",
        {},
    )

    with pytest.raises(
        ValueError,
        match="Unsupported encryption protocol: unknown",
    ):
        create_backend("unknown", {})
