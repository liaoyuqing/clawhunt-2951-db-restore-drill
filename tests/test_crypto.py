"""Envelope encryption: roundtrip, tamper detection, truncation."""

from __future__ import annotations

import os

import pytest

import drill_db_restore as drill

PASSPHRASE = "correct horse battery staple"


def test_roundtrip_small_file(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes("member portal 会员企业 backup payload\n".encode("utf-8") * 10)
    sealed = tmp_path / "plain.enc"
    info = drill.encrypt_file(plain, sealed, PASSPHRASE)
    assert info["cipher"] == "AES-256-GCM"
    assert info["chunks"] == 1
    assert sealed.read_bytes()[: len(drill.MAGIC)] == drill.MAGIC

    restored = tmp_path / "restored.bin"
    out = drill.decrypt_file(sealed, restored, PASSPHRASE)
    assert restored.read_bytes() == plain.read_bytes()
    assert out["plain_sha256"] == info["plain_sha256"]
    assert out["plain_size"] == info["plain_size"]


def test_roundtrip_multiple_chunks_and_empty_file(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(os.urandom(drill.CHUNK_SIZE * 2 + 1234))
    sealed = tmp_path / "plain.enc"
    info = drill.encrypt_file(plain, sealed, PASSPHRASE)
    assert info["chunks"] == 3
    restored = tmp_path / "restored.bin"
    drill.decrypt_file(sealed, restored, PASSPHRASE)
    assert restored.read_bytes() == plain.read_bytes()

    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    empty_sealed = tmp_path / "empty.enc"
    empty_info = drill.encrypt_file(empty, empty_sealed, PASSPHRASE)
    assert empty_info["chunks"] == 0
    empty_restored = tmp_path / "empty.restored.bin"
    drill.decrypt_file(empty_sealed, empty_restored, PASSPHRASE)
    assert empty_restored.read_bytes() == b""


def test_ciphertext_differs_from_plaintext(tmp_path):
    plain = tmp_path / "plain.bin"
    payload = b"A" * 4096
    plain.write_bytes(payload)
    sealed = tmp_path / "plain.enc"
    drill.encrypt_file(plain, sealed, PASSPHRASE)
    assert payload not in sealed.read_bytes()


def test_wrong_passphrase_is_rejected(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"data" * 1000)
    sealed = tmp_path / "plain.enc"
    drill.encrypt_file(plain, sealed, PASSPHRASE)
    with pytest.raises(drill.IntegrityError):
        drill.decrypt_file(sealed, tmp_path / "out.bin", "wrong passphrase")


def test_tampered_ciphertext_is_rejected(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(os.urandom(4096))
    sealed = tmp_path / "plain.enc"
    drill.encrypt_file(plain, sealed, PASSPHRASE)
    blob = bytearray(sealed.read_bytes())
    blob[-100] ^= 0x01
    sealed.write_bytes(bytes(blob))
    with pytest.raises(drill.IntegrityError):
        drill.decrypt_file(sealed, tmp_path / "out.bin", PASSPHRASE)


def test_truncated_ciphertext_is_rejected(tmp_path):
    plain = tmp_path / "plain.bin"
    plain.write_bytes(os.urandom(drill.CHUNK_SIZE + 512))
    sealed = tmp_path / "plain.enc"
    info = drill.encrypt_file(plain, sealed, PASSPHRASE)
    assert info["chunks"] == 2

    # Cut the file exactly at the end of the first chunk so the reader sees a
    # well formed chunk stream that stops one chunk short of the header count.
    blob = sealed.read_bytes()
    header_len = int.from_bytes(blob[len(drill.MAGIC): len(drill.MAGIC) + 4], "big")
    offset = len(drill.MAGIC) + 4 + header_len
    first_chunk_len = int.from_bytes(blob[offset: offset + 4], "big")
    sealed.write_bytes(blob[: offset + 4 + first_chunk_len])

    with pytest.raises(drill.IntegrityError) as excinfo:
        drill.decrypt_file(sealed, tmp_path / "out.bin", PASSPHRASE)
    assert "truncated" in str(excinfo.value)


def test_non_backup_input_is_rejected(tmp_path):
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(b"not an encrypted artifact at all")
    with pytest.raises(drill.IntegrityError):
        drill.decrypt_file(garbage, tmp_path / "out.bin", PASSPHRASE)
