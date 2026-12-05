"""Orchestration des détecteurs."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from .detectors import Detector, Notifier, StreamingDetector
from .models import Alert, LogEntry


def sort_alerts(alerts: Iterable[Alert]) -> list[Alert]:
    """Tri par sévérité décroissante, puis par date de début croissante."""
    return sorted(alerts, key=lambda a: (-a.severity, a.start, a.ip, a.rule))


class DetectionEngine:
    """Exécute une liste de détecteurs et agrège leurs alertes."""

    def __init__(self, detectors: Sequence[Detector]) -> None:
        if not detectors:
            raise ValueError("au moins un détecteur est requis")
        self.detectors = list(detectors)

    def run(self, entries: Iterable[LogEntry]) -> list[Alert]:
        """Mode batch : chaque détecteur analyse l'ensemble des événements.

        Les événements sont matérialisés une seule fois (plusieurs détecteurs
        les parcourent) ; seules les lignes reconnues sont conservées, jamais
        le fichier brut.
        """
        events = entries if isinstance(entries, list) else list(entries)
        alerts: list[Alert] = []
        for detector in self.detectors:
            alerts.extend(detector.detect(events))
        return sort_alerts(alerts)

    # --------------------------------------------------- mode incrémental
    @property
    def streaming_detectors(self) -> list[StreamingDetector]:
        return [d for d in self.detectors if isinstance(d, StreamingDetector)]

    def start_stream(self, notifier: Notifier | None = None) -> None:
        for detector in self.streaming_detectors:
            detector.reset()
            detector.notifier = notifier

    def feed(self, entry: LogEntry) -> list[Alert]:
        alerts: list[Alert] = []
        for detector in self.streaming_detectors:
            alerts.extend(detector.feed(entry))
        return sort_alerts(alerts)

    def flush(self) -> list[Alert]:
        alerts: list[Alert] = []
        for detector in self.streaming_detectors:
            alerts.extend(detector.flush())
        return sort_alerts(alerts)
