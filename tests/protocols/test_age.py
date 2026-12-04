"""Tests for the age encryption protocol."""

from pathlib import Path

import pytest
from pyrage import decrypt
from pyrage import encrypt
from pyrage import x25519
from pyrage.x25519 import Identity

from cryptid.backend import BackendOption
from cryptid.protocols.age import AgeEncryptionBackend
from cryptid.protocols.age import generate_identity
from cryptid.protocols.age import initialize_identity
from cryptid.protocols.age import load_identity
from cryptid.protocols.age import save_identity


@pytest.mark.age
def test_age_encrypt_decrypt() -> None:
    """Encrypt and decrypt data using age."""
    identity = x25519.Identity.generate()
    recipient = identity.to_public()

    plaintext = b"secret data"

    encrypted = encrypt(
        plaintext,
        [recipient],
    )

    decrypted = decrypt(
        encrypted,
        [identity],
    )

    assert decrypted == plaintext


@pytest.mark.age
def test_age_backend_encrypt_decrypt(tmp_path: Path) -> None:
    """Encrypt and decrypt a file using the age backend."""
    identity = Identity.generate()
    identity_path = tmp_path / "identity"

    save_identity(
        identity,
        identity_path,
    )

    recipient = str(identity.to_public())

    backend = AgeEncryptionBackend(
        recipients=[recipient],
        identity=identity_path,
    )

    plaintext_path = tmp_path / "secret.txt"
    encrypted_path = tmp_path / "secret.txt.enc"
    decrypted_path = tmp_path / "secret.decrypted.txt"

    plaintext = b"secret data"

    plaintext_path.write_bytes(plaintext)

    backend.encrypt(
        plaintext_path,
        encrypted_path,
    )

    assert encrypted_path.exists()
    assert encrypted_path.read_bytes() != plaintext

    backend.decrypt(
        encrypted_path,
        decrypted_path,
    )

    assert decrypted_path.exists()
    assert decrypted_path.read_bytes() == plaintext


@pytest.mark.age
def test_generate_identity() -> None:
    """Generate an identity that can encrypt and decrypt data."""
    identity = generate_identity()
    recipient = identity.to_public()

    plaintext = b"secret data"

    encrypted = encrypt(
        plaintext,
        [recipient],
    )

    decrypted = decrypt(
        encrypted,
        [identity],
    )

    assert decrypted == plaintext


@pytest.mark.age
def test_save_and_load_identity(tmp_path: Path) -> None:
    """Save and load an age identity."""
    identity = Identity.generate()
    path = tmp_path / "identity"

    save_identity(
        identity,
        path,
    )

    loaded = load_identity(path)

    plaintext = b"secret data"

    encrypted = encrypt(
        plaintext,
        [identity.to_public()],
    )

    decrypted = decrypt(
        encrypted,
        [loaded],
    )

    assert decrypted == plaintext


@pytest.mark.age
def test_config_options() -> None:
    """Expose age encryption configuration options."""
    assert AgeEncryptionBackend.config_options == (
        BackendOption(
            name="recipients",
            type="string",
            multiple=True,
            help="Age recipient(s) used for encryption.",
        ),
        BackendOption(
            name="identity",
            type="path",
            help="Path to the age identity file.",
        ),
    )


@pytest.mark.age
def test_initialize_identity(tmp_path: Path) -> None:
    """Test that an age identity is generated and saved."""
    identity_path = tmp_path / "nested" / "age" / "identity"

    identity = initialize_identity(identity_path)

    assert identity_path.is_file()
    assert str(load_identity(identity_path).to_public()) == str(identity.to_public())


@pytest.mark.age
def test_initialize_identity_refuses_existing_identity(
    tmp_path: Path,
) -> None:
    """Test that an existing age identity is not overwritten."""
    identity_path = tmp_path / "identity"

    identity = initialize_identity(identity_path)

    with pytest.raises(FileExistsError):
        initialize_identity(identity_path)

    assert str(load_identity(identity_path).to_public()) == str(identity.to_public())
