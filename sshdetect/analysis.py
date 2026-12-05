"""Étape 3 — Analyse statistique (pandas) et visualisation (matplotlib)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # rendu fichier uniquement, aucune fenêtre graphique

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402

from .models import EventType, LogEntry  # noqa: E402

FAILURE_TYPES = [t.value for t in EventType if t.is_auth_failure]
COLUMNS = ["timestamp", "event_type", "ip", "username", "port", "method", "count"]

# Palette (validée daltonisme, cf. README) : texte encre, série 1 bleu, série 2 orange.
INK = "#191919"
INK_SECONDARY = "#666666"
GRID = "#e5e5e5"
SERIES_1 = "#257de0"
SERIES_2 = "#f47230"


def entries_to_dataframe(entries: Iterable[LogEntry]) -> pd.DataFrame:
    """Charge les événements dans un ``DataFrame`` (une ligne par événement)."""
    records = (
        (e.timestamp, e.event_type.value, e.ip, e.username, e.port, e.method, e.count)
        for e in entries
    )
    df = pd.DataFrame.from_records(records, columns=COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["count"] = df["count"].astype("int64")
    return df


@dataclass
class Statistics:
    """Résultats de l'analyse statistique."""

    total_events: int
    total_failures: int
    invalid_failures: int
    invalid_ratio: float
    accepted: int
    distinct_ips: int
    distinct_failing_ips: int
    period_start: datetime | None
    period_end: datetime | None
    events_by_type: pd.Series
    top_ips: pd.DataFrame
    hourly: pd.DataFrame
    top_users: pd.DataFrame
    top_ips_share: float
    root_share: float


def compute_statistics(df: pd.DataFrame, top_n: int = 10) -> Statistics:
    failures = df[df["event_type"].isin(FAILURE_TYPES)]
    invalid_mask = failures["event_type"] == EventType.FAILED_PASSWORD_INVALID_USER.value
    total_failures = int(failures["count"].sum())
    invalid_failures = int(failures.loc[invalid_mask, "count"].sum())

    # Top N des IP les plus actives en échecs d'authentification
    per_ip = failures.groupby("ip").agg(
        echecs=("count", "sum"),
        comptes_distincts=("username", "nunique"),
        premier=("timestamp", "min"),
        dernier=("timestamp", "max"),
    )
    invalid_per_ip = failures[invalid_mask].groupby("ip")["count"].sum()
    per_ip["echecs_invalides"] = invalid_per_ip.reindex(per_ip.index, fill_value=0)
    top_ips = per_ip.sort_values(["echecs", "dernier"], ascending=[False, True]).head(top_n)
    top_ips = top_ips.reset_index()

    # Répartition horaire (heure de la journée), échecs existants / invalides
    hours = failures.assign(
        heure=failures["timestamp"].dt.hour,
        categorie=invalid_mask.map({True: "invalide", False: "existant"}),
    )
    hourly = (
        hours.pivot_table(index="heure", columns="categorie", values="count",
                          aggfunc="sum", fill_value=0)
        .reindex(index=range(24), columns=["existant", "invalide"], fill_value=0)
        .astype("int64")
    )
    hourly["total"] = hourly["existant"] + hourly["invalide"]

    # Noms d'utilisateurs les plus ciblés
    top_users = (
        failures.groupby("username")
        .agg(echecs=("count", "sum"), ip_distinctes=("ip", "nunique"))
        .sort_values("echecs", ascending=False)
        .head(top_n)
        .reset_index()
    )

    events_by_type = df.groupby("event_type")["count"].sum().sort_values(ascending=False)
    root_failures = int(failures.loc[failures["username"] == "root", "count"].sum())

    return Statistics(
        total_events=int(df["count"].sum()),
        total_failures=total_failures,
        invalid_failures=invalid_failures,
        invalid_ratio=(invalid_failures / total_failures) if total_failures else 0.0,
        accepted=int(df.loc[df["event_type"] == EventType.ACCEPTED.value, "count"].sum()),
        distinct_ips=int(df["ip"].nunique()),
        distinct_failing_ips=int(failures["ip"].nunique()),
        period_start=df["timestamp"].min().to_pydatetime() if len(df) else None,
        period_end=df["timestamp"].max().to_pydatetime() if len(df) else None,
        events_by_type=events_by_type,
        top_ips=top_ips,
        hourly=hourly,
        top_users=top_users,
        top_ips_share=(float(top_ips["echecs"].sum()) / total_failures) if total_failures else 0.0,
        root_share=(root_failures / total_failures) if total_failures else 0.0,
    )


# ----------------------------------------------------------------- graphiques
def _style_axes(ax, value_axis: str) -> None:
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=INK_SECONDARY, labelsize=9)
    ax.grid(axis=value_axis, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.xaxis.label.set_color(INK)
    ax.yaxis.label.set_color(INK)
    ax.title.set_color(INK)


def _barh_ranking(labels, values, title: str, xlabel: str, ylabel: str, path: Path) -> Path:
    fig, ax = plt.subplots(figsize=(9, 5.2), dpi=150)
    positions = range(len(labels))
    ax.barh(positions, values, color=SERIES_1, height=0.62, edgecolor="white", linewidth=1)
    ax.set_yticks(list(positions), labels=labels, fontfamily="monospace")
    ax.invert_yaxis()  # le plus grand en haut
    vmax = max(values) if len(values) else 1
    for pos, value in zip(positions, values):
        ax.text(value + vmax * 0.01, pos, f"{value}", va="center", ha="left",
                fontsize=8.5, color=INK_SECONDARY)
    ax.set_xlim(0, vmax * 1.1)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_title(title, fontsize=12, loc="left", pad=12, fontweight="bold")
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    _style_axes(ax, "x")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return path


def plot_top_ips(stats: Statistics, path: Path) -> Path:
    top = stats.top_ips
    return _barh_ranking(
        list(top["ip"]), [int(v) for v in top["echecs"]],
        f"Top {len(top)} des adresses IP par échecs d'authentification",
        "Nombre d'échecs de mot de passe (événements)", "Adresse IP source", path,
    )


def plot_top_users(stats: Statistics, path: Path) -> Path:
    top = stats.top_users
    labels = [name if name else "(vide)" for name in top["username"]]
    return _barh_ranking(
        labels, [int(v) for v in top["echecs"]],
        f"Top {len(top)} des noms d'utilisateurs ciblés",
        "Nombre d'échecs de mot de passe (événements)", "Nom d'utilisateur", path,
    )


def plot_hourly(stats: Statistics, path: Path) -> Path:
    hourly = stats.hourly
    fig, ax = plt.subplots(figsize=(9, 4.8), dpi=150)
    hours = list(hourly.index)
    ax.bar(hours, hourly["existant"], color=SERIES_1, width=0.78, edgecolor="white",
           linewidth=1, label="Utilisateur existant")
    ax.bar(hours, hourly["invalide"], bottom=hourly["existant"], color=SERIES_2, width=0.78,
           edgecolor="white", linewidth=1, label="Utilisateur invalide")
    ax.set_xticks(hours, labels=[f"{h:02d}" for h in hours])
    ax.set_xlim(-0.6, 23.6)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_title("Répartition horaire des échecs d'authentification", fontsize=12,
                 loc="left", pad=12, fontweight="bold")
    ax.set_xlabel("Heure de la journée (h, heure locale du serveur)")
    ax.set_ylabel("Nombre d'échecs (événements)")
    legend = ax.legend(frameon=False, fontsize=9, loc="upper left")
    for text in legend.get_texts():
        text.set_color(INK)
    _style_axes(ax, "y")
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return path


def make_charts(stats: Statistics, directory: Path) -> dict[str, Path]:
    """Produit les graphiques PNG ; retourne ``{clé: chemin}``."""
    directory.mkdir(parents=True, exist_ok=True)
    charts: dict[str, Path] = {}
    if stats.total_failures:
        charts["top_ips"] = plot_top_ips(stats, directory / "top_ips.png")
        charts["hourly"] = plot_hourly(stats, directory / "repartition_horaire.png")
        charts["top_users"] = plot_top_users(stats, directory / "top_utilisateurs.png")
    return charts
