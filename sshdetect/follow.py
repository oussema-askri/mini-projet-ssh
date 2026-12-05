"""Bonus — Suivi continu d'un fichier en croissance (équivalent de ``tail -f``).

Le fichier est lu en binaire pour disposer d'offsets fiables ; les lignes
incomplètes (écriture en cours) sont mises en tampon jusqu'au ``\\n``. La
troncature (``logrotate copytruncate``) et le remplacement du fichier
(rotation par renommage) sont détectés et gérés.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import BinaryIO

StopCondition = Callable[[], bool]


def _same_file(handle: BinaryIO, path: Path) -> bool:
    try:
        return os.path.samestat(os.fstat(handle.fileno()), path.stat())
    except FileNotFoundError:
        return True  # fichier momentanément absent pendant une rotation : on attend


def follow(
    path: Path,
    poll_interval: float = 1.0,
    from_start: bool = False,
    stop: StopCondition | None = None,
    idle_timeout: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Iterator[str]:
    """Génère les nouvelles lignes complètes ajoutées à ``path``.

    * ``from_start`` : lit d'abord le contenu existant (sinon démarre à la fin) ;
    * ``stop`` : condition d'arrêt testée à chaque attente ;
    * ``idle_timeout`` : s'arrête après ce nombre de secondes sans nouvelle ligne.
    """
    path = Path(path)
    handle = path.open("rb")
    try:
        if not from_start:
            handle.seek(0, os.SEEK_END)
        pending = b""
        idle = 0.0
        while True:
            chunk = handle.readline()
            if chunk:
                idle = 0.0
                pending += chunk
                if pending.endswith(b"\n"):
                    yield pending.decode("utf-8", errors="replace").rstrip("\r\n")
                    pending = b""
                continue

            if stop is not None and stop():
                return
            if idle_timeout is not None and idle >= idle_timeout:
                return
            # Troncature : le fichier est devenu plus court que notre position.
            try:
                if path.stat().st_size < handle.tell():
                    handle.seek(0)
                    pending = b""
                    continue
            except FileNotFoundError:
                pass
            # Rotation : un nouveau fichier porte désormais ce nom.
            if not _same_file(handle, path):
                handle.close()
                handle = path.open("rb")
                pending = b""
                continue
            sleep(poll_interval)
            idle += poll_interval
    finally:
        handle.close()
