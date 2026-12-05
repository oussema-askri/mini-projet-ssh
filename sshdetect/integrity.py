"""Intégrité des preuves : empreinte SHA-256 calculée par blocs."""

from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK_SIZE = 64 * 1024


def sha256_file(path: Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Empreinte SHA-256 hexadécimale, lecture par blocs (mémoire constante)."""
    if chunk_size <= 0:
        raise ValueError("chunk_size doit être positif")
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()
