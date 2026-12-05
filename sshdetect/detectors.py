"""Étape 2 — Détecteurs de règles.

Architecture
------------
* :class:`Detector` : classe abstraite (module ``abc``) dont l'unique méthode
  abstraite est ``detect(entries) -> list[Alert]``.
* :class:`StreamingDetector` : spécialisation *incrémentale* qui traite un
  événement à la fois (``feed``) puis clôture (``flush``). ``detect`` en est
  dérivé automatiquement. Le même code sert donc au mode batch et au mode de
  suivi continu (``--follow``).

Complexité
----------
Chaque détecteur parcourt les événements **une seule fois**. Les fenêtres
glissantes sont des ``collections.deque`` par IP : chaque événement y entre une
fois et en sort au plus une fois, d'où un coût total **O(n)** (amorti), jamais
quadratique.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from operator import attrgetter
from typing import ClassVar

from .models import Alert, EventType, LogEntry, Severity

DEFAULT_THRESHOLD = 5  # N : comme « maxretry » de fail2ban
DEFAULT_WINDOW_MINUTES = 10  # T : comme « findtime » de fail2ban
DEFAULT_MIN_USERS = 5  # K : au-delà, l'hypothèse « faute de frappe » ne tient plus

Notifier = Callable[[str], None]


def format_duration(delta: timedelta) -> str:
    """Durée lisible en français : « 1 h 05 min », « 12 min 30 s », « 8 s »."""
    seconds = int(delta.total_seconds())
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes:02d} min"
    if minutes:
        return f"{minutes} min {secs:02d} s"
    return f"{secs} s"


class Detector(ABC):
    """Règle de détection : transforme des événements en alertes."""

    rule: ClassVar[str] = "GENERIC"

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Analyse les événements et retourne la liste des alertes levées."""


class StreamingDetector(Detector):
    """Détecteur incrémental : ``feed`` un événement à la fois, puis ``flush``.

    Les événements doivent arriver dans l'ordre chronologique ; ``detect`` les
    trie au préalable (tri stable, O(n) sur une entrée déjà triée).
    """

    def __init__(self) -> None:
        self.notifier: Notifier | None = None
        self.reset()

    @abstractmethod
    def reset(self) -> None:
        """Remet l'état interne à zéro."""

    @abstractmethod
    def feed(self, entry: LogEntry) -> list[Alert]:
        """Traite un événement ; retourne les alertes *finalisées* par celui-ci."""

    def flush(self) -> list[Alert]:
        """Clôt les incidents encore ouverts (fin de fichier ou arrêt du suivi)."""
        return []

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        self.reset()
        alerts: list[Alert] = []
        for entry in sorted(entries, key=attrgetter("timestamp")):
            alerts.extend(self.feed(entry))
        alerts.extend(self.flush())
        return alerts

    def _notify(self, message: str) -> None:
        if self.notifier is not None:
            self.notifier(message)


def _require_positive(name: str, value: int | timedelta) -> None:
    zero = timedelta(0) if isinstance(value, timedelta) else 0
    if value <= zero:
        raise ValueError(f"{name} doit être strictement positif")


def _top_user(users: Counter[str]) -> str:
    if not users:
        return "?"
    name, _ = users.most_common(1)[0]
    return name or "(vide)"


# --------------------------------------------------------------------------
# Force brute
# --------------------------------------------------------------------------
@dataclass
class _Incident:
    start: datetime
    end: datetime
    total: int
    users: Counter[str] = field(default_factory=Counter)


class BruteForceDetector(StreamingDetector):
    """Au moins ``threshold`` échecs depuis une même IP en ``window`` glissante.

    Pour ne pas produire une alerte par échec, les échecs consécutifs d'une IP
    sont regroupés en **incident** : il s'ouvre quand la fenêtre glissante
    atteint le seuil, s'étend tant que les échecs se succèdent à moins de
    ``window`` d'intervalle, et produit *une* alerte à sa clôture, avec le
    nombre total d'échecs et la période complète de l'attaque.

    Sévérité : MEDIUM, HIGH à partir de ``4 × threshold`` échecs.
    """

    rule = "BRUTE_FORCE"

    def __init__(
        self,
        threshold: int = DEFAULT_THRESHOLD,
        window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES),
    ) -> None:
        _require_positive("threshold", threshold)
        _require_positive("window", window)
        self.threshold = threshold
        self.window = window
        super().__init__()

    def reset(self) -> None:
        self._windows: defaultdict[str, deque[tuple[datetime, int, str]]] = defaultdict(deque)
        self._sums: defaultdict[str, int] = defaultdict(int)
        self._incidents: dict[str, _Incident] = {}

    def feed(self, entry: LogEntry) -> list[Alert]:
        if not entry.event_type.is_auth_failure:
            return []
        ip, now = entry.ip, entry.timestamp
        user = entry.username or ""
        alerts: list[Alert] = []

        incident = self._incidents.get(ip)
        if incident is not None and now - incident.end > self.window:
            alerts.append(self._close(ip))
            incident = None

        window = self._windows[ip]
        window.append((now, entry.count, user))
        self._sums[ip] += entry.count
        while now - window[0][0] > self.window:  # sortie des échecs trop anciens
            _, old_count, _ = window.popleft()
            self._sums[ip] -= old_count

        if incident is not None:
            incident.end = now
            incident.total += entry.count
            incident.users[user] += entry.count
        elif self._sums[ip] >= self.threshold:
            users: Counter[str] = Counter()
            for _, count, name in window:
                users[name] += count
            self._incidents[ip] = _Incident(window[0][0], now, self._sums[ip], users)
            self._notify(
                f"[{now:%Y-%m-%d %H:%M:%S}] seuil force brute franchi : {ip} "
                f"({self._sums[ip]} échecs en {format_duration(now - window[0][0])})"
            )
        return alerts

    def flush(self) -> list[Alert]:
        return [self._close(ip) for ip in list(self._incidents)]

    def _close(self, ip: str) -> Alert:
        incident = self._incidents.pop(ip)
        severity = Severity.HIGH if incident.total >= 4 * self.threshold else Severity.MEDIUM
        return Alert(
            severity=severity,
            rule=self.rule,
            ip=ip,
            event_count=incident.total,
            start=incident.start,
            end=incident.end,
            description=(
                f"{incident.total} échecs de mot de passe en "
                f"{format_duration(incident.end - incident.start)} sur "
                f"{len(incident.users)} compte(s), principalement « {_top_user(incident.users)} »"
            ),
        )


# --------------------------------------------------------------------------
# Énumération d'utilisateurs
# --------------------------------------------------------------------------
_ATTEMPT_TYPES = frozenset(
    {
        EventType.FAILED_PASSWORD,
        EventType.FAILED_PASSWORD_INVALID_USER,
        EventType.FAILED_OTHER_METHOD,
        EventType.ACCEPTED,
    }
)


@dataclass
class _UserActivity:
    start: datetime
    end: datetime
    attempts: int = 0
    users: set[str] = field(default_factory=set)
    invalid_users: set[str] = field(default_factory=set)


class UserEnumerationDetector(StreamingDetector):
    """Une même IP essaie au moins ``min_users`` noms d'utilisateurs distincts.

    Le comptage porte sur toute la période analysée (la règle vise les
    balayages lents qu'une fenêtre courte ne verrait pas). Les lignes
    « Invalid user X » apportent des noms même sans essai de mot de passe ;
    ``event_count`` ne compte que les tentatives d'authentification réelles.

    Sévérité : LOW, MEDIUM à partir de ``2 × min_users`` noms, HIGH à partir
    de ``4 × min_users``.
    """

    rule = "USER_ENUMERATION"

    def __init__(self, min_users: int = DEFAULT_MIN_USERS) -> None:
        _require_positive("min_users", min_users)
        self.min_users = min_users
        super().__init__()

    def reset(self) -> None:
        self._activity: dict[str, _UserActivity] = {}

    def feed(self, entry: LogEntry) -> list[Alert]:
        if entry.username is None:
            return []
        if entry.event_type not in _ATTEMPT_TYPES and entry.event_type is not EventType.INVALID_USER:
            return []
        activity = self._activity.get(entry.ip)
        if activity is None:
            activity = self._activity[entry.ip] = _UserActivity(entry.timestamp, entry.timestamp)
        activity.end = entry.timestamp
        if entry.event_type in _ATTEMPT_TYPES:
            activity.attempts += entry.count
        if entry.event_type in (EventType.INVALID_USER, EventType.FAILED_PASSWORD_INVALID_USER):
            activity.invalid_users.add(entry.username)
        before = len(activity.users)
        activity.users.add(entry.username)
        if before < self.min_users <= len(activity.users):
            self._notify(
                f"[{entry.timestamp:%Y-%m-%d %H:%M:%S}] énumération : {entry.ip} "
                f"a essayé {len(activity.users)} noms d'utilisateurs distincts"
            )
        return []  # alerte émise à la clôture, avec le décompte final

    def flush(self) -> list[Alert]:
        alerts = []
        for ip, activity in self._activity.items():
            distinct = len(activity.users)
            if distinct < self.min_users:
                continue
            if distinct >= 4 * self.min_users:
                severity = Severity.HIGH
            elif distinct >= 2 * self.min_users:
                severity = Severity.MEDIUM
            else:
                severity = Severity.LOW
            sample = ", ".join(sorted(activity.users)[:6])
            alerts.append(
                Alert(
                    severity=severity,
                    rule=self.rule,
                    ip=ip,
                    event_count=activity.attempts,
                    start=activity.start,
                    end=activity.end,
                    description=(
                        f"{distinct} noms d'utilisateurs distincts essayés "
                        f"(dont {len(activity.invalid_users)} inexistants), ex. : {sample}"
                    ),
                )
            )
        self._activity = {}
        return alerts


# --------------------------------------------------------------------------
# Compromission probable
# --------------------------------------------------------------------------
class CompromiseDetector(StreamingDetector):
    """Connexion *réussie* depuis une IP qui vient d'enchaîner des échecs.

    Si, dans la fenêtre ``window`` qui précède une connexion acceptée, la même
    IP a cumulé au moins ``min_failures`` échecs de mot de passe, la
    connexion est probablement le fruit de la force brute : sévérité CRITICAL.
    """

    rule = "COMPROMISE"

    def __init__(
        self,
        min_failures: int = DEFAULT_THRESHOLD,
        window: timedelta = timedelta(minutes=DEFAULT_WINDOW_MINUTES),
    ) -> None:
        _require_positive("min_failures", min_failures)
        _require_positive("window", window)
        self.min_failures = min_failures
        self.window = window
        super().__init__()

    def reset(self) -> None:
        self._failures: defaultdict[str, deque[tuple[datetime, int]]] = defaultdict(deque)
        self._sums: defaultdict[str, int] = defaultdict(int)

    def _expire(self, ip: str, now: datetime) -> None:
        failures = self._failures[ip]
        while failures and now - failures[0][0] > self.window:
            _, count = failures.popleft()
            self._sums[ip] -= count

    def feed(self, entry: LogEntry) -> list[Alert]:
        ip, now = entry.ip, entry.timestamp
        if entry.event_type.is_auth_failure:
            self._failures[ip].append((now, entry.count))
            self._sums[ip] += entry.count
            self._expire(ip, now)
            return []
        if entry.event_type is not EventType.ACCEPTED:
            return []
        self._expire(ip, now)
        failures = self._sums[ip]
        if failures < self.min_failures:
            return []
        start = self._failures[ip][0][0]
        self._failures[ip].clear()
        self._sums[ip] = 0
        alert = Alert(
            severity=Severity.CRITICAL,
            rule=self.rule,
            ip=ip,
            event_count=failures + entry.count,
            start=start,
            end=now,
            description=(
                f"Connexion réussie pour « {entry.username} » ({entry.method}) après "
                f"{failures} échecs en {format_duration(now - start)} : compromission probable"
            ),
        )
        self._notify(f"[{now:%Y-%m-%d %H:%M:%S}] COMPROMISSION PROBABLE : {ip} -> {entry.username}")
        return [alert]
