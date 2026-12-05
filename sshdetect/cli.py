"""Interface en ligne de commande (argparse) avec validation stricte des entrées."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from . import __version__
from .detectors import DEFAULT_MIN_USERS, DEFAULT_THRESHOLD, DEFAULT_WINDOW_MINUTES
from .document import strip_control
from .parser import DEFAULT_YEAR

DEFAULT_OUTPUT_DIR = "rapport"  # relatif au répertoire courant, modifiable par --output
MAX_LOG_SIZE = 20 * 1024**3  # garde-fou : 20 Go


# ------------------------------------------------------------ validateurs
def bounded_int(low: int, high: int) -> Callable[[str], int]:
    def parse(text: str) -> int:
        try:
            value = int(text, 10)
        except ValueError:
            raise argparse.ArgumentTypeError(f"entier attendu, reçu {text!r}") from None
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"doit être compris entre {low} et {high}")
        return value

    return parse


def bounded_float(low: float, high: float) -> Callable[[str], float]:
    def parse(text: str) -> float:
        try:
            value = float(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"nombre attendu, reçu {text!r}") from None
        if value != value or not low < value <= high:  # rejette NaN, inf, <= low
            raise argparse.ArgumentTypeError(f"doit être dans l'intervalle ]{low}, {high}]")
        return value

    return parse


def log_file(text: str) -> Path:
    """Fichier de logs : doit exister, être un fichier régulier lisible et de taille raisonnable."""
    path = Path(text).expanduser()
    if not path.exists():
        raise argparse.ArgumentTypeError(f"fichier introuvable : {text}")
    if not path.is_file():
        raise argparse.ArgumentTypeError(f"pas un fichier régulier : {text}")
    size = path.stat().st_size
    if size > MAX_LOG_SIZE:
        raise argparse.ArgumentTypeError("fichier trop volumineux (> 20 Go)")
    try:
        with path.open("rb"):
            pass
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"fichier illisible : {exc.strerror}") from None
    return path.resolve()


def output_dir(text: str) -> Path:
    path = Path(text).expanduser()
    if path.exists() and not path.is_dir():
        raise argparse.ArgumentTypeError(f"existe déjà et n'est pas un répertoire : {text}")
    return path


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="report.py",
        description="Détecte les attaques par force brute dans des journaux SSH et produit "
        "un rapport (Markdown + HTML).",
        epilog="Exemple : python report.py data/SSH_2k.log --threshold 5 --window 10 --users 5",
    )
    parser.add_argument("logfile", type=log_file, help="journal sshd à analyser")
    detection = parser.add_argument_group("seuils de détection")
    detection.add_argument(
        "-t", "--threshold", type=bounded_int(1, 100_000), default=DEFAULT_THRESHOLD, metavar="N",
        help=f"N : échecs depuis une même IP pour lever une alerte de force brute, et "
        f"échecs préalables pour qualifier une compromission (défaut : {DEFAULT_THRESHOLD}, "
        "comme maxretry de fail2ban)",
    )
    detection.add_argument(
        "-w", "--window", type=bounded_float(0, 7 * 24 * 60), default=DEFAULT_WINDOW_MINUTES,
        metavar="T",
        help=f"T : fenêtre glissante en minutes (défaut : {DEFAULT_WINDOW_MINUTES}, comme "
        "findtime de fail2ban)",
    )
    detection.add_argument(
        "-u", "--users", type=bounded_int(1, 100_000), default=DEFAULT_MIN_USERS, metavar="K",
        help=f"K : noms d'utilisateurs distincts essayés par une IP pour signaler une "
        f"énumération (défaut : {DEFAULT_MIN_USERS})",
    )
    parser.add_argument(
        "--year", type=bounded_int(1970, 2100), default=DEFAULT_YEAR,
        help=f"année de référence, absente des logs syslog (défaut : {DEFAULT_YEAR})",
    )
    parser.add_argument(
        "-o", "--output", type=output_dir, default=Path(DEFAULT_OUTPUT_DIR), metavar="DIR",
        help=f"répertoire de sortie du rapport (défaut : ./{DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--top", type=bounded_int(1, 100), default=10, help="taille des classements (défaut : 10)"
    )
    bonus = parser.add_argument_group("bonus")
    bonus.add_argument("--json", action="store_true", help="exporte aussi les alertes en JSON")
    bonus.add_argument(
        "--ml", action="store_true", help="ajoute le détecteur IsolationForest (scikit-learn)"
    )
    bonus.add_argument(
        "-f", "--follow", action="store_true",
        help="suivi continu du fichier (équivalent de tail -f) ; Ctrl+C pour arrêter",
    )
    bonus.add_argument(
        "--from-start", action="store_true", help="avec --follow : lit d'abord le contenu existant"
    )
    bonus.add_argument(
        "--interval", type=bounded_float(0.01, 60), default=1.0, metavar="S",
        help="avec --follow : intervalle de scrutation en secondes (défaut : 1)",
    )
    bonus.add_argument(
        "--idle-timeout", type=bounded_float(0, 86_400), default=None, metavar="S",
        help="avec --follow : s'arrête après S secondes sans nouvelle ligne",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


# --------------------------------------------------------------- commandes
def _say(message: str) -> None:
    """Affiche un message en neutralisant les séquences de contrôle issues des logs."""
    print(strip_control(message), flush=True)


def run_report(args: argparse.Namespace) -> int:
    from .exporters import export_alerts_json
    from .reporting import ALERTS_JSON, AnalysisConfig, analyse, console_summary, metadata, write_reports

    config = AnalysisConfig(
        threshold=args.threshold, window_minutes=args.window, min_users=args.users,
        year=args.year, top=args.top, with_ml=args.ml,
    )
    args.output.mkdir(parents=True, exist_ok=True)
    result = analyse(args.logfile, config, args.output)
    md_path, html_path = write_reports(result, args.output)
    for line in console_summary(result):
        _say(line)
    _say(f"Rapport Markdown : {md_path}")
    _say(f"Rapport HTML     : {html_path}")
    for path in result.charts.values():
        _say(f"Graphique        : {path}")
    if args.json:
        alerts = result.alerts + (result.ml_alerts or [])
        json_path = export_alerts_json(alerts, args.output / ALERTS_JSON, metadata(result))
        _say(f"Export JSON      : {json_path}")
    return 0 if result.integrity_ok else 3


def run_follow(args: argparse.Namespace) -> int:
    from datetime import timedelta

    from .detectors import BruteForceDetector, CompromiseDetector, UserEnumerationDetector
    from .engine import DetectionEngine
    from .follow import follow
    from .parser import LogParser

    window = timedelta(minutes=args.window)
    engine = DetectionEngine([
        BruteForceDetector(args.threshold, window),
        UserEnumerationDetector(args.users),
        CompromiseDetector(args.threshold, window),
    ])
    engine.start_stream(notifier=lambda msg: _say(f"  >> {msg}"))
    parser = LogParser(year=args.year)

    def show(alert) -> None:
        _say(f"[ALERTE {alert.severity.name}] {alert.rule} {alert.ip} : {alert.description} "
             f"({alert.start:%H:%M:%S} -> {alert.end:%H:%M:%S})")

    _say(f"Suivi de {args.logfile.name} (N={args.threshold}, T={args.window:g} min, "
         f"K={args.users}) — Ctrl+C pour arrêter")
    try:
        for line in follow(args.logfile, poll_interval=args.interval,
                           from_start=args.from_start, idle_timeout=args.idle_timeout):
            entry = parser.parse_line(line)
            if entry is not None:
                for alert in engine.feed(entry):
                    show(alert)
    except KeyboardInterrupt:
        _say("Arrêt demandé.")
    final = engine.flush()
    if final:
        _say("Incidents clôturés à l'arrêt :")
        for alert in final:
            show(alert)
    stats = parser.stats
    _say(f"Lignes lues : {stats.lines_read}, reconnues : {stats.lines_recognized}, "
         f"ignorées : {stats.lines_ignored} (dont {stats.lines_malformed} mal formées)")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")  # pas de plantage sur console non UTF-8
    args = build_arg_parser().parse_args(argv)
    if args.follow:
        return run_follow(args)
    return run_report(args)
