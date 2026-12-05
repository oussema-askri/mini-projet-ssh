"""Bonus — Détecteur statistique (IsolationForest) comparé aux règles fixes.

Chaque IP source devient un vecteur de caractéristiques comportementales ;
une forêt d'isolement repère les IP dont le comportement s'écarte de la masse,
sans seuil fixé à la main. ``scikit-learn`` n'est importé qu'à l'usage : le
reste de l'outil fonctionne sans lui.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

import pandas as pd

from .analysis import FAILURE_TYPES, entries_to_dataframe
from .detectors import Detector
from .models import Alert, EventType, LogEntry, Severity

FEATURES = [
    "echecs",
    "echecs_invalides",
    "comptes_distincts",
    "duree_min",
    "echecs_par_min",
    "part_root",
    "dns_suspect",
    "scans",
    "succes",
]


def ip_features(df: pd.DataFrame) -> pd.DataFrame:
    """Une ligne par IP, colonnes :data:`FEATURES`."""
    if df.empty:
        return pd.DataFrame(columns=FEATURES)
    weighted = df.assign(
        echec=df["count"].where(df["event_type"].isin(FAILURE_TYPES), 0),
        echec_invalide=df["count"].where(
            df["event_type"] == EventType.FAILED_PASSWORD_INVALID_USER.value, 0),
        echec_root=df["count"].where(
            df["event_type"].isin(FAILURE_TYPES) & (df["username"] == "root"), 0),
        dns=(df["event_type"] == EventType.BREAK_IN_ATTEMPT.value).astype(int),
        scan=(df["event_type"] == EventType.NO_IDENTIFICATION.value).astype(int),
        ok=df["count"].where(df["event_type"] == EventType.ACCEPTED.value, 0),
    )
    grouped = weighted.groupby("ip")
    features = pd.DataFrame({
        "echecs": grouped["echec"].sum(),
        "echecs_invalides": grouped["echec_invalide"].sum(),
        "comptes_distincts": grouped["username"].nunique(),
        "duree_min": (grouped["timestamp"].max() - grouped["timestamp"].min())
        .dt.total_seconds() / 60,
        "part_root": grouped["echec_root"].sum(),
        "dns_suspect": grouped["dns"].sum(),
        "scans": grouped["scan"].sum(),
        "succes": grouped["ok"].sum(),
    })
    features["echecs_par_min"] = features["echecs"] / features["duree_min"].clip(lower=1)
    features["part_root"] = (features["part_root"] / features["echecs"].where(features["echecs"] > 0)).fillna(0)
    return features[FEATURES].astype(float)


@dataclass
class MLComparison:
    rule_ips: set[str]
    ml_ips: set[str]

    @property
    def both(self) -> set[str]:
        return self.rule_ips & self.ml_ips

    @property
    def only_rules(self) -> set[str]:
        return self.rule_ips - self.ml_ips

    @property
    def only_ml(self) -> set[str]:
        return self.ml_ips - self.rule_ips


class IsolationForestDetector(Detector):
    """Signale les IP au comportement atypique (sévérité MEDIUM, HIGH si très atypique)."""

    rule = "ISOLATION_FOREST"

    def __init__(self, contamination: float | str = "auto", random_state: int = 42) -> None:
        self.contamination = contamination
        self.random_state = random_state
        self.scores: pd.Series | None = None
        self.features: pd.DataFrame | None = None

    def detect(self, entries: Iterable[LogEntry]) -> list[Alert]:
        import numpy as np
        from sklearn.ensemble import IsolationForest

        df = entries_to_dataframe(entries)
        features = ip_features(df)
        self.features = features
        if len(features) < 3:
            return []
        matrix = np.log1p(features.to_numpy())  # atténue l'écart d'échelle des compteurs
        model = IsolationForest(
            n_estimators=300, contamination=self.contamination, random_state=self.random_state
        )
        labels = model.fit_predict(matrix)
        scores = pd.Series(-model.score_samples(matrix), index=features.index)  # haut = atypique
        self.scores = scores
        cutoff = scores.quantile(0.95)

        spans = df.groupby("ip")["timestamp"].agg(["min", "max"])
        alerts = []
        for ip, label in zip(features.index, labels):
            if label != -1:
                continue
            row = features.loc[ip]
            alerts.append(
                Alert(
                    severity=Severity.HIGH if scores[ip] >= cutoff else Severity.MEDIUM,
                    rule=self.rule,
                    ip=str(ip),
                    event_count=int(row["echecs"] + row["succes"]),
                    start=spans.loc[ip, "min"].to_pydatetime(),
                    end=spans.loc[ip, "max"].to_pydatetime(),
                    description=(
                        f"Comportement atypique (score {scores[ip]:.2f}) : "
                        f"{int(row['echecs'])} échecs, {int(row['comptes_distincts'])} comptes, "
                        f"{row['echecs_par_min']:.1f} échecs/min, {int(row['succes'])} succès"
                    ),
                )
            )
        return alerts


def compare(rule_alerts: Iterable[Alert], ml_alerts: Iterable[Alert]) -> MLComparison:
    return MLComparison(
        rule_ips={a.ip for a in rule_alerts},
        ml_ips={a.ip for a in ml_alerts},
    )
