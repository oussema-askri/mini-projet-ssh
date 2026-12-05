"""Modèle de données : types d'événements, entrées de journal et alertes.

Toutes les classes de données sont immuables (``frozen=True``) : une fois
extraite du journal, une preuve ne doit plus être modifiée par le programme.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum, IntEnum


class EventType(Enum):
    """Types d'événements d'authentification reconnus dans les logs ``sshd``.

    Les trois premiers sont exigés par le sujet. Les suivants ont été
    identifiés en inventoriant les motifs réels du jeu Loghub (voir README,
    section « Types d'événements »).
    """

    # --- types exigés -------------------------------------------------------
    # Bandit B105 (faux positif, justifié dans audit/AUDIT.md) : ces chaînes sont des
    # identifiants de type d'événement contenant le mot « password », pas des secrets.
    FAILED_PASSWORD = "failed_password"  # nosec B105
    """Échec de mot de passe pour un utilisateur existant."""

    FAILED_PASSWORD_INVALID_USER = "failed_password_invalid_user"  # nosec B105
    """Échec de mot de passe pour un utilisateur qui n'existe pas."""

    ACCEPTED = "accepted"
    """Connexion réussie (mot de passe, clé publique...)."""

    # --- types supplémentaires (justifiés dans le README) -------------------
    INVALID_USER = "invalid_user"
    """« Invalid user X from IP » : tentative sur un compte inexistant, émise
    même quand le client n'essaie aucun mot de passe (sondage de comptes)."""

    FAILED_OTHER_METHOD = "failed_other_method"
    """Échec d'une autre méthode (``none``, ``publickey``) : sondage des
    méthodes d'authentification acceptées par le serveur."""

    BREAK_IN_ATTEMPT = "break_in_attempt"
    """« reverse mapping checking getaddrinfo ... POSSIBLE BREAK-IN ATTEMPT! » :
    le DNS inverse de la source est incohérent (usurpation possible)."""

    NO_IDENTIFICATION = "no_identification"
    """« Did not receive identification string » : connexion TCP ouverte puis
    abandonnée sans échange SSH, typique d'un scanner de ports."""

    @property
    def is_auth_failure(self) -> bool:
        """Vrai pour les échecs de *mot de passe* (devinette de secret).

        ``FAILED_OTHER_METHOD`` n'est volontairement pas compté : un « Failed
        none » précède presque toujours un « Failed password » dans la même
        connexion, le compter doublerait les échecs.
        """
        return self in (EventType.FAILED_PASSWORD, EventType.FAILED_PASSWORD_INVALID_USER)

    @property
    def label(self) -> str:
        """Libellé français pour le rapport."""
        return _EVENT_LABELS[self]


_EVENT_LABELS = {
    EventType.FAILED_PASSWORD: "Échec mot de passe (utilisateur existant)",
    EventType.FAILED_PASSWORD_INVALID_USER: "Échec mot de passe (utilisateur invalide)",
    EventType.ACCEPTED: "Connexion réussie",
    EventType.INVALID_USER: "Utilisateur invalide annoncé",
    EventType.FAILED_OTHER_METHOD: "Échec autre méthode (none/publickey)",
    EventType.BREAK_IN_ATTEMPT: "DNS inverse incohérent (POSSIBLE BREAK-IN)",
    EventType.NO_IDENTIFICATION: "Connexion sans identification SSH (scan)",
}


@dataclass(frozen=True, slots=True)
class LogEntry:
    """Un événement d'authentification extrait d'une ligne de journal.

    ``count`` vaut plus que 1 quand syslog a compressé des lignes identiques
    (« message repeated N times: [...] ») : ignorer ce mécanisme sous-estimerait
    le nombre réel d'échecs.
    """

    timestamp: datetime
    event_type: EventType
    ip: str
    username: str | None = None
    port: int | None = None
    pid: int | None = None
    method: str | None = None
    count: int = 1
    line_number: int = 0

    def __post_init__(self) -> None:
        if self.count < 1:
            raise ValueError("count doit être >= 1")


class Severity(IntEnum):
    """Niveaux de sévérité ordonnés (comparables entre eux)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True, slots=True)
class Alert:
    """Alerte produite par un détecteur."""

    severity: Severity
    rule: str
    ip: str
    event_count: int
    start: datetime
    end: datetime
    description: str

    def __post_init__(self) -> None:
        if self.end < self.start:
            raise ValueError("la fin de la période précède son début")

    @property
    def duration_seconds(self) -> float:
        return (self.end - self.start).total_seconds()

    def to_dict(self) -> dict[str, object]:
        """Représentation sérialisable en JSON."""
        return {
            "severity": self.severity.name,
            "rule": self.rule,
            "ip": self.ip,
            "event_count": self.event_count,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "duration_seconds": self.duration_seconds,
            "description": self.description,
        }
