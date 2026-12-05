"""Étape 1 — Lecture et parsing des journaux ``sshd``.

Choix documenté pour l'année
----------------------------
Le format syslog BSD (RFC 3164) n'inclut pas l'année. Le parseur part d'une
**année de référence explicite** (paramètre ``year``, option ``--year`` en
ligne de commande ; par défaut :data:`DEFAULT_YEAR`) et **incrémente l'année
lorsqu'il détecte un passage décembre → janvier** (le mois recule d'au moins
six mois entre deux lignes consécutives). Ainsi un journal qui couvre
« Dec 31 » puis « Jan 1 » reste chronologique. La valeur par défaut 2024 est
arbitraire mais bissextile, pour qu'une ligne datée du 29 février soit valide.
L'année n'influence aucune détection (seuls les écarts de temps comptent) :
elle ne sert qu'à construire des ``datetime`` complets.
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from .models import EventType, LogEntry

DEFAULT_YEAR = 2024
MAX_LINE_LENGTH = 8192  # une ligne syslog légitime est bien plus courte

_MONTHS = {
    name: index
    for index, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}

# En-tête syslog : "Dec 10 06:55:46 LabSZ sshd[24200]: <message>"
_HEADER_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s"
    r"(?P<host>\S+)\s(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)

_REPEATED_RE = re.compile(r"^message repeated (?P<n>\d+) times: \[\s*(?P<inner>.*)\]$")

_FAILED_RE = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>.*?) "
    r"from (?P<ip>\S+) port (?P<port>\d+)(?: ssh2)?$"
)
_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)"
    r"(?: ssh2)?(?:: .*)?$"
)
_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?$"
)
_BREAK_IN_RE = re.compile(
    r"^(?:reverse mapping checking getaddrinfo for \S+ \[(?P<ip>[^\]]+)\] failed"
    r"|Address (?P<ip2>\S+) maps to \S+, but this does not map back to the address)"
    r"\s*-\s*POSSIBLE BREAK-IN ATTEMPT!?$"
)
_NO_IDENT_RE = re.compile(r"^Did not receive identification string from (?P<ip>\S+)")

# Méthodes dont l'échec correspond à un mot de passe deviné.
_PASSWORD_METHODS = frozenset({"password", "keyboard-interactive/pam"})


class MalformedLineError(ValueError):
    """Ligne dont la structure est invalide (en-tête, date, IP ou port)."""


@dataclass
class ParserStats:
    """Compteurs consultables après traitement.

    ``lines_read == lines_recognized + lines_ignored`` et
    ``lines_ignored == lines_irrelevant + lines_malformed``.
    """

    lines_read: int = 0
    lines_recognized: int = 0
    lines_ignored: int = 0
    lines_malformed: int = 0
    events_by_type: Counter[EventType] = field(default_factory=Counter)

    @property
    def lines_irrelevant(self) -> int:
        """Lignes bien formées mais sans motif d'authentification utile."""
        return self.lines_ignored - self.lines_malformed

    def as_dict(self) -> dict[str, int]:
        return {
            "lines_read": self.lines_read,
            "lines_recognized": self.lines_recognized,
            "lines_ignored": self.lines_ignored,
            "lines_irrelevant": self.lines_irrelevant,
            "lines_malformed": self.lines_malformed,
        }


def read_lines(path: Path) -> Iterator[str]:
    """Générateur : lit le fichier ligne par ligne sans le charger en mémoire.

    Les octets non UTF-8 (fréquents dans des noms d'utilisateur forgés par un
    attaquant) sont remplacés au lieu de faire échouer la lecture.
    """
    with Path(path).open("r", encoding="utf-8", errors="replace", newline="") as handle:
        for line in handle:
            yield line.rstrip("\r\n")


class LogParser:
    """Transforme des lignes ``sshd`` en objets :class:`LogEntry`.

    Le parseur est *tolérant* : aucune ligne ne lève d'exception vers
    l'appelant ; les lignes mal formées ou non pertinentes sont comptées puis
    ignorées. Les compteurs sont cumulatifs ; :meth:`reset` les remet à zéro.
    """

    def __init__(self, year: int = DEFAULT_YEAR) -> None:
        if not 1970 <= year <= 2100:
            raise ValueError("année de référence hors de [1970, 2100]")
        self.start_year = year
        self.stats = ParserStats()
        self._year = year
        self._last_month: int | None = None

    # ------------------------------------------------------------------ API
    def reset(self) -> None:
        self.stats = ParserStats()
        self._year = self.start_year
        self._last_month = None

    def parse_file(self, path: Path) -> Iterator[LogEntry]:
        """Retourne un itérateur paresseux de :class:`LogEntry` pour un fichier."""
        return self.parse_lines(read_lines(path))

    def parse_lines(self, lines: Iterable[str]) -> Iterator[LogEntry]:
        """Itérateur de :class:`LogEntry` à partir de n'importe quelle source de lignes."""
        for line in lines:
            entry = self.parse_line(line)
            if entry is not None:
                yield entry

    def parse_line(self, line: str) -> LogEntry | None:
        """Analyse une ligne ; retourne ``None`` si elle est ignorée."""
        self.stats.lines_read += 1
        line_number = self.stats.lines_read
        try:
            entry = self._parse(line.rstrip("\r\n"), line_number)
        except MalformedLineError:
            self.stats.lines_ignored += 1
            self.stats.lines_malformed += 1
            return None
        if entry is None:
            self.stats.lines_ignored += 1
            return None
        self.stats.lines_recognized += 1
        self.stats.events_by_type[entry.event_type] += entry.count
        return entry

    # ------------------------------------------------------------ internals
    def _parse(self, line: str, line_number: int) -> LogEntry | None:
        if not line or len(line) > MAX_LINE_LENGTH:
            raise MalformedLineError("ligne vide ou trop longue")
        header = _HEADER_RE.match(line)
        if header is None:
            raise MalformedLineError("en-tête syslog invalide")
        timestamp = self._build_timestamp(header["month"], header["day"], header["time"])
        if header["proc"] != "sshd":
            return None
        pid = int(header["pid"]) if header["pid"] else None
        return self._parse_message(header["msg"].strip(), timestamp, pid, line_number)

    def _build_timestamp(self, month_name: str, day: str, clock: str) -> datetime:
        month = _MONTHS.get(month_name)
        if month is None:
            raise MalformedLineError(f"mois inconnu : {month_name!r}")
        if self._last_month is not None and self._last_month - month >= 6:
            self._year += 1  # passage décembre -> janvier
        hour, minute, second = (int(part) for part in clock.split(":"))
        try:
            timestamp = datetime(self._year, month, int(day), hour, minute, second)
        except ValueError as exc:  # 30 février, 25:00:00...
            raise MalformedLineError(str(exc)) from exc
        self._last_month = month
        return timestamp

    def _parse_message(
        self, msg: str, timestamp: datetime, pid: int | None, line_number: int, count: int = 1
    ) -> LogEntry | None:
        common = {"timestamp": timestamp, "pid": pid, "line_number": line_number, "count": count}

        if (match := _REPEATED_RE.match(msg)) is not None:
            repeat = int(match["n"])
            if repeat < 1:
                raise MalformedLineError("nombre de répétitions invalide")
            return self._parse_message(
                match["inner"].strip(), timestamp, pid, line_number, count=repeat
            )

        if (match := _FAILED_RE.match(msg)) is not None:
            method = match["method"]
            invalid = match["invalid"] is not None
            if method in _PASSWORD_METHODS:
                event_type = (
                    EventType.FAILED_PASSWORD_INVALID_USER if invalid else EventType.FAILED_PASSWORD
                )
            else:
                event_type = EventType.FAILED_OTHER_METHOD
            return LogEntry(
                event_type=event_type,
                ip=_validate_ip(match["ip"]),
                username=_clean_user(match["user"]),
                port=_validate_port(match["port"]),
                method=method,
                **common,
            )

        if (match := _ACCEPTED_RE.match(msg)) is not None:
            return LogEntry(
                event_type=EventType.ACCEPTED,
                ip=_validate_ip(match["ip"]),
                username=_clean_user(match["user"]),
                port=_validate_port(match["port"]),
                method=match["method"],
                **common,
            )

        if (match := _INVALID_USER_RE.match(msg)) is not None:
            return LogEntry(
                event_type=EventType.INVALID_USER,
                ip=_validate_ip(match["ip"]),
                username=_clean_user(match["user"]),
                port=_validate_port(match["port"]) if match["port"] else None,
                **common,
            )

        if (match := _BREAK_IN_RE.match(msg)) is not None:
            return LogEntry(
                event_type=EventType.BREAK_IN_ATTEMPT,
                ip=_validate_ip(match["ip"] or match["ip2"]),
                **common,
            )

        if (match := _NO_IDENT_RE.match(msg)) is not None:
            return LogEntry(
                event_type=EventType.NO_IDENTIFICATION,
                ip=_validate_ip(match["ip"]),
                **common,
            )

        return None  # ligne sshd sans motif d'authentification exploitable


def _validate_ip(raw: str) -> str:
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError as exc:
        raise MalformedLineError(f"adresse IP invalide : {raw!r}") from exc


def _validate_port(raw: str) -> int:
    port = int(raw)
    if not 0 < port < 65536:
        raise MalformedLineError(f"port invalide : {port}")
    return port


def _clean_user(raw: str) -> str:
    """Normalise le nom d'utilisateur (espaces parasites, ex. « invalid user  0101 »)."""
    return raw.strip()
