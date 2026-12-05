"""Pipeline d'analyse complet et génération du rapport (Markdown + HTML)."""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from . import __version__
from .analysis import Statistics, compute_statistics, entries_to_dataframe, make_charts
from .detectors import (
    BruteForceDetector,
    CompromiseDetector,
    UserEnumerationDetector,
    format_duration,
)
from .document import (
    Badge,
    BulletList,
    Code,
    Document,
    Heading,
    Image,
    Paragraph,
    Strong,
    Table,
    render_html,
    render_markdown,
)
from .engine import DetectionEngine
from .integrity import sha256_file
from .models import Alert, EventType, LogEntry, Severity
from .parser import LogParser, ParserStats

FIGURES_DIR = "figures"
REPORT_MD = "rapport.md"
REPORT_HTML = "rapport.html"
ALERTS_JSON = "alertes.json"


@dataclass
class AnalysisConfig:
    threshold: int
    window_minutes: float
    min_users: int
    year: int
    top: int = 10
    with_ml: bool = False

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)


@dataclass
class AnalysisResult:
    log_name: str
    file_size: int
    sha256_before: str
    sha256_after: str
    analysed_at: datetime
    config: AnalysisConfig
    parser_stats: ParserStats
    entries: list[LogEntry]
    alerts: list[Alert]
    stats: Statistics
    elapsed_seconds: float
    charts: dict[str, Path] = field(default_factory=dict)
    ml_alerts: list[Alert] | None = None
    ml_features: pd.DataFrame | None = None
    ml_error: str | None = None

    @property
    def integrity_ok(self) -> bool:
        return self.sha256_before == self.sha256_after


def build_engine(config: AnalysisConfig) -> DetectionEngine:
    return DetectionEngine(
        [
            BruteForceDetector(threshold=config.threshold, window=config.window),
            UserEnumerationDetector(min_users=config.min_users),
            CompromiseDetector(min_failures=config.threshold, window=config.window),
        ]
    )


def analyse(log_path: Path, config: AnalysisConfig, output_dir: Path) -> AnalysisResult:
    """Exécute la chaîne complète : empreinte, parsing, détection, statistiques, graphiques."""
    started = time.perf_counter()
    analysed_at = datetime.now().astimezone()
    sha_before = sha256_file(log_path)

    parser = LogParser(year=config.year)
    entries = list(parser.parse_file(log_path))  # seules les lignes reconnues sont gardées
    alerts = build_engine(config).run(entries)

    df = entries_to_dataframe(entries)
    stats = compute_statistics(df, top_n=config.top)
    charts = make_charts(stats, output_dir / FIGURES_DIR)

    ml_alerts = ml_features = ml_error = None
    if config.with_ml:
        try:
            from .ml import IsolationForestDetector

            ml_detector = IsolationForestDetector()
            ml_alerts = sorted(ml_detector.detect(entries), key=lambda a: (-a.severity, a.start))
            ml_features = ml_detector.features
        except ImportError:
            ml_error = "scikit-learn n'est pas installé (pip install scikit-learn)"

    sha_after = sha256_file(log_path)  # le fichier n'a pas changé pendant l'analyse
    return AnalysisResult(
        log_name=log_path.name,
        file_size=log_path.stat().st_size,
        sha256_before=sha_before,
        sha256_after=sha_after,
        analysed_at=analysed_at,
        config=config,
        parser_stats=parser.stats,
        entries=entries,
        alerts=alerts,
        stats=stats,
        elapsed_seconds=time.perf_counter() - started,
        charts=charts,
        ml_alerts=ml_alerts,
        ml_features=ml_features,
        ml_error=ml_error,
    )


# ------------------------------------------------------------ formatage
def fmt_int(value: float) -> str:
    return f"{int(value):,}".replace(",", " ")


def fmt_pct(ratio: float) -> str:
    return f"{ratio * 100:.1f}".replace(".", ",") + " %"


def fmt_dt(value: datetime | None) -> str:
    return value.strftime("%d/%m/%Y %H:%M:%S") if value else "—"


def fmt_size(size: int) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if size < 1024 or unit == "Go":
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}".replace(".", ",")
        size /= 1024
    return f"{size} o"


def metadata(result: AnalysisResult) -> dict[str, object]:
    """Métadonnées communes au rapport et à l'export JSON."""
    cfg = result.config
    return {
        "tool": f"sshdetect {__version__}",
        "log_file": result.log_name,
        "log_size_bytes": result.file_size,
        "sha256": result.sha256_before,
        "integrity_verified": result.integrity_ok,
        "analysed_at": result.analysed_at.isoformat(timespec="seconds"),
        "reference_year": cfg.year,
        "parameters": {
            "threshold": cfg.threshold,
            "window_minutes": cfg.window_minutes,
            "min_users": cfg.min_users,
        },
        "counters": result.parser_stats.as_dict(),
    }


# ------------------------------------------------------------- rapport
def _severity_counts(alerts: list[Alert]) -> Counter[Severity]:
    return Counter(alert.severity for alert in alerts)


def _alert_rows(alerts: list[Alert]) -> list[list[object]]:
    return [
        [Badge(a.severity.name), a.rule, Code(a.ip), fmt_int(a.event_count),
         fmt_dt(a.start), fmt_dt(a.end), a.description]
        for a in alerts
    ]


def build_document(result: AnalysisResult) -> Document:
    cfg, stats, pstats = result.config, result.stats, result.parser_stats
    alerts = result.alerts
    sev = _severity_counts(alerts)
    doc = Document("Rapport d'analyse — tentatives d'intrusion SSH")

    # ---------------------------------------------------------- en-tête
    doc.add(
        Paragraph(
            f"Rapport généré automatiquement par report.py (sshdetect {__version__}) "
            f"le {result.analysed_at.strftime('%d/%m/%Y à %H:%M:%S')} "
            f"(UTC{result.analysed_at.strftime('%z')[:3]}:{result.analysed_at.strftime('%z')[3:]})."
        ),
        Heading(2, "1. Preuve analysée et intégrité"),
        Table(
            ["Élément", "Valeur"],
            [
                ["Fichier analysé", Code(result.log_name)],
                ["Taille", f"{fmt_size(result.file_size)} ({fmt_int(result.file_size)} octets)"],
                ["Empreinte SHA-256", Code(result.sha256_before)],
                ["Empreinte recalculée après analyse",
                 "identique — fichier non modifié" if result.integrity_ok
                 else "DIFFÉRENTE — le fichier a changé pendant l'analyse !"],
                ["Date de l'analyse", result.analysed_at.isoformat(timespec="seconds")],
                ["Période couverte par les logs",
                 f"{fmt_dt(stats.period_start)} → {fmt_dt(stats.period_end)}"],
                ["Année de référence (absente des logs)",
                 f"{cfg.year} (choix explicite, passage déc. → janv. géré)"],
                ["Paramètres de détection",
                 f"N = {cfg.threshold} échecs, T = {cfg.window_minutes:g} min, "
                 f"K = {cfg.min_users} utilisateurs distincts"],
            ],
        ),
    )

    # ----------------------------------------------------- résumé chiffré
    top_ip = stats.top_ips.iloc[0] if len(stats.top_ips) else None
    compromises = [a for a in alerts if a.rule == CompromiseDetector.rule]
    highlights: list[object] = [
        [Strong(fmt_int(stats.total_failures)), " échecs de mot de passe provenant de ",
         Strong(fmt_int(stats.distinct_failing_ips)), " adresses IP, dont ",
         Strong(fmt_pct(stats.invalid_ratio)), " sur des comptes inexistants."],
        [Strong(fmt_int(len(alerts))), " alertes : ",
         ", ".join(f"{sev[s]} {s.name}" for s in sorted(Severity, reverse=True)), "."],
    ]
    if top_ip is not None:
        highlights.append(
            ["Source la plus active : ", Code(str(top_ip["ip"])), f" avec {fmt_int(top_ip['echecs'])} échecs ",
             f"({fmt_pct(top_ip['echecs'] / stats.total_failures)} du total) entre "
             f"{top_ip['premier']:%H:%M:%S} et {top_ip['dernier']:%H:%M:%S}."]
        )
    highlights.append(
        [Strong(f"{len(compromises)} compromission(s) probable(s)"),
         " détectée(s)." if compromises else
         " : aucune connexion réussie ne fait suite à une rafale d'échecs depuis la même IP."]
    )
    highlights.append(
        [Strong(fmt_pct(stats.root_share)), " des échecs visent le compte ", Code("root"), "."]
    )
    doc.add(
        Heading(2, "2. Résumé chiffré"),
        BulletList(highlights),
        Heading(3, "Traitement du fichier"),
        Table(
            ["Compteur", "Valeur"],
            [
                ["Lignes lues", fmt_int(pstats.lines_read)],
                ["Lignes reconnues (événements d'authentification)", fmt_int(pstats.lines_recognized)],
                ["Lignes ignorées", fmt_int(pstats.lines_ignored)],
                ["— dont non pertinentes (pam_unix, déconnexions...)", fmt_int(pstats.lines_irrelevant)],
                ["— dont mal formées", fmt_int(pstats.lines_malformed)],
                ["Durée de l'analyse", f"{result.elapsed_seconds:.2f} s".replace(".", ",")],
            ],
            align=["l", "r"],
        ),
        Heading(3, "Événements par type"),
        Table(
            ["Type d'événement", "Code", "Occurrences"],
            [[t.label, Code(t.value), fmt_int(pstats.events_by_type.get(t, 0))] for t in EventType],
            align=["l", "l", "r"],
        ),
        Paragraph(
            "Les occurrences tiennent compte des lignes « message repeated N times » de "
            "syslog : une telle ligne compte pour N événements."
        ),
    )

    # ---------------------------------------------------------- alertes
    doc.add(Heading(2, "3. Alertes classées par sévérité"))
    if alerts:
        doc.add(
            Paragraph(
                "Tri par sévérité décroissante puis par date de début. Une alerte de force "
                "brute couvre un incident complet : du premier échec de la fenêtre qui a "
                "franchi le seuil jusqu'au dernier échec de la rafale."
            ),
            Table(["Sévérité", "Règle", "IP", "Évén.", "Début", "Fin", "Description"],
                  _alert_rows(alerts), align=["l", "l", "l", "r", "l", "l", "l"],
                  css_class="alerts"),
        )
    else:
        doc.add(Paragraph("Aucune alerte avec les seuils choisis."))

    accepted = [e for e in result.entries if e.event_type is EventType.ACCEPTED]
    if accepted:
        failures_by_ip = Counter()
        for e in result.entries:
            if e.event_type.is_auth_failure:
                failures_by_ip[e.ip] += e.count
        doc.add(
            Heading(3, "Connexions réussies à vérifier"),
            Paragraph("Toute connexion acceptée doit être confirmée auprès de son titulaire."),
            Table(
                ["Date", "Utilisateur", "IP", "Méthode", "Échecs depuis cette IP (total)"],
                [[fmt_dt(e.timestamp), Code(e.username or ""), Code(e.ip), e.method or "?",
                  fmt_int(failures_by_ip[e.ip])] for e in accepted[:50]],
                align=["l", "l", "l", "l", "r"],
            ),
        )

    # ------------------------------------------------- analyse statistique
    doc.add(Heading(2, "4. Analyse statistique"))
    doc.add(
        Heading(3, f"Top {len(stats.top_ips)} des adresses IP (échecs d'authentification)"),
        Table(
            ["#", "Adresse IP", "Échecs", "dont utilisateurs invalides", "Comptes distincts",
             "Premier échec", "Dernier échec"],
            [[i, Code(str(r["ip"])), fmt_int(r["echecs"]), fmt_int(r["echecs_invalides"]),
              fmt_int(r["comptes_distincts"]), fmt_dt(r["premier"]), fmt_dt(r["dernier"])]
             for i, r in enumerate(stats.top_ips.to_dict("records"), start=1)],
            align=["r", "l", "r", "r", "r", "l", "l"],
        ),
        Paragraph(f"Ces {len(stats.top_ips)} adresses concentrent "
                  f"{fmt_pct(stats.top_ips_share)} des échecs."),
    )
    if "top_ips" in result.charts:
        doc.add(Image(f"{FIGURES_DIR}/{result.charts['top_ips'].name}",
                      "Top des adresses IP par nombre d'échecs",
                      "Figure 1 — Adresses IP les plus actives (échecs de mot de passe)."))

    active_hours = stats.hourly[stats.hourly["total"] > 0]
    doc.add(
        Heading(3, "Répartition horaire des tentatives"),
        Table(
            ["Heure", "Échecs (utilisateur existant)", "Échecs (utilisateur invalide)", "Total"],
            [[f"{h:02d}h–{(h + 1) % 24:02d}h", fmt_int(r["existant"]), fmt_int(r["invalide"]),
              fmt_int(r["total"])] for h, r in active_hours.iterrows()],
            align=["l", "r", "r", "r"],
        ),
    )
    if "hourly" in result.charts:
        doc.add(Image(f"{FIGURES_DIR}/{result.charts['hourly'].name}",
                      "Répartition horaire des échecs",
                      "Figure 2 — Échecs par heure de la journée (heures sans activité incluses)."))

    doc.add(
        Heading(3, "Noms d'utilisateurs les plus ciblés"),
        Table(
            ["#", "Utilisateur", "Échecs", "IP distinctes"],
            [[i, Code(str(r["username"]) or "(vide)"), fmt_int(r["echecs"]), fmt_int(r["ip_distinctes"])]
             for i, r in enumerate(stats.top_users.to_dict("records"), start=1)],
            align=["r", "l", "r", "r"],
        ),
    )
    if "top_users" in result.charts:
        doc.add(Image(f"{FIGURES_DIR}/{result.charts['top_users'].name}",
                      "Noms d'utilisateurs les plus ciblés",
                      "Figure 3 — Comptes visés par les échecs de mot de passe."))
    doc.add(
        Heading(3, "Proportion d'échecs sur utilisateurs invalides"),
        Paragraph(
            [Strong(fmt_pct(stats.invalid_ratio)), f" des échecs ({fmt_int(stats.invalid_failures)} "
             f"sur {fmt_int(stats.total_failures)}) visent des comptes qui n'existent pas : "
             "signature d'attaques par dictionnaire de noms, sans connaissance préalable du serveur. "
             "Le reste vise surtout des comptes génériques présents sur tout système Unix."]
        ),
    )

    # ------------------------------------------------------------ bonus ML
    if cfg.with_ml:
        _add_ml_section(doc, result)

    # ---------------------------------------------------- recommandations
    _add_recommendations(doc, result)

    doc.add(
        Heading(2, "Limites"),
        Paragraph(
            "Analyse a posteriori fondée sur des seuils fixes : une IP partagée (NAT, proxy "
            "d'entreprise) peut produire des faux positifs ; une attaque distribuée ou très lente "
            "peut rester sous les seuils (faux négatifs). La discussion complète figure dans la "
            "note d'analyse critique (docs/note_analyse_critique.md)."
        ),
    )
    return doc


def _add_ml_section(doc: Document, result: AnalysisResult) -> None:
    doc.add(Heading(2, "5. Bonus — détecteur statistique (IsolationForest)"))
    if result.ml_error or result.ml_alerts is None:
        doc.add(Paragraph(f"Non exécuté : {result.ml_error or 'données insuffisantes'}."))
        return
    from .ml import compare

    rule_alerts = [a for a in result.alerts]
    comparison = compare(rule_alerts, result.ml_alerts)
    n_ips = 0 if result.ml_features is None else len(result.ml_features)
    doc.add(
        Paragraph(
            f"Chaque IP ({n_ips} au total) est décrite par 9 caractéristiques (échecs, échecs sur "
            "comptes invalides, comptes distincts, durée, débit d'échecs par minute, part de root, "
            "DNS suspects, scans, succès), passées en log(1+x). La forêt d'isolement "
            "(300 arbres, contamination « auto », graine fixe) signale les IP atypiques sans seuil "
            "manuel."
        ),
        Table(
            ["Comparaison des IP signalées", "Nombre", "Adresses"],
            [
                ["Règles ET IsolationForest", len(comparison.both),
                 ", ".join(sorted(comparison.both)) or "—"],
                ["Règles seulement", len(comparison.only_rules),
                 ", ".join(sorted(comparison.only_rules)) or "—"],
                ["IsolationForest seulement", len(comparison.only_ml),
                 ", ".join(sorted(comparison.only_ml)) or "—"],
            ],
            align=["l", "r", "l"],
        ),
    )
    if result.ml_alerts:
        doc.add(Table(["Sévérité", "Règle", "IP", "Évén.", "Début", "Fin", "Description"],
                      _alert_rows(result.ml_alerts), align=["l", "l", "l", "r", "l", "l", "l"],
                      css_class="alerts"))
    doc.add(
        Paragraph(
            "Lecture : les règles sont explicables et reproductibles (« 5 échecs en 10 min ») ; "
            "le modèle repère des profils inhabituels sans seuil, y compris légitimes (une IP qui "
            "ne fait qu'une connexion réussie est rare donc « atypique »). Il complète les règles "
            "pour orienter l'investigation mais ne les remplace pas."
        ),
    )


def _add_recommendations(doc: Document, result: AnalysisResult) -> None:
    cfg, stats = result.config, result.stats
    bf_alerts = [a for a in result.alerts if a.rule == BruteForceDetector.rule]
    avoided = sum(max(a.event_count - cfg.threshold, 0) for a in bf_alerts)
    avoided_ratio = avoided / stats.total_failures if stats.total_failures else 0
    password_logins = sum(
        e.count for e in result.entries
        if e.event_type is EventType.ACCEPTED and e.method == "password"
    )
    enum_alerts = [a for a in result.alerts if a.rule == UserEnumerationDetector.rule]
    scans = result.parser_stats.events_by_type.get(EventType.NO_IDENTIFICATION, 0)
    dns = result.parser_stats.events_by_type.get(EventType.BREAK_IN_ATTEMPT, 0)

    doc.add(
        Heading(2, "Recommandations de remédiation"),
        BulletList(
            [
                [Strong("1. Authentification par clé uniquement. "),
                 "Dans ", Code("/etc/ssh/sshd_config"), " : ",
                 Code("PasswordAuthentication no"), ", ", Code("KbdInteractiveAuthentication no"),
                 ", ", Code("PubkeyAuthentication yes"),
                 " (MFA en plus pour les comptes d'administration). ",
                 f"Justification : les {fmt_int(stats.total_failures)} échecs observés sont "
                 f"tous des devinettes de mot de passe, issues de {fmt_int(stats.distinct_failing_ips)} IP ; "
                 f"{password_logins} connexion(s) réussie(s) sur {stats.accepted} reposaient sur un "
                 "simple mot de passe — un seul mot de passe faible deviné suffit donc à compromettre "
                 "le serveur. Avec des clés, ces attaques deviennent inopérantes quel que soit leur volume."],
                [Strong("2. Interdire la connexion directe de root et restreindre les comptes. "),
                 Code("PermitRootLogin no"), " et ", Code("AllowUsers"), "/", Code("AllowGroups"),
                 " (liste blanche des comptes autorisés). ",
                 f"Justification : {fmt_pct(stats.root_share)} des échecs ciblent root, seul compte "
                 "présent sur toutes les machines et qui donne un contrôle total ; "
                 f"{fmt_pct(stats.invalid_ratio)} des échecs visent des comptes inexistants "
                 f"({len(enum_alerts)} IP ont balayé au moins {cfg.min_users} noms). Une liste "
                 "blanche rejette ces essais d'emblée, et passer par un compte nominatif puis sudo "
                 "assure la traçabilité."],
                [Strong("3. Blocage automatique des adresses répétées. "),
                 f"fail2ban (prison sshd : maxretry = {cfg.threshold}, "
                 f"findtime = {cfg.window_minutes:g}m, bantime ≥ 1h, prison « recidive » pour les "
                 "récidivistes) complété par ", Code("MaxAuthTries 3"), ". ",
                 f"Justification : les {len(stats.top_ips)} IP les plus actives produisent "
                 f"{fmt_pct(stats.top_ips_share)} des échecs ; avec les seuils de cet outil, "
                 f"{len({a.ip for a in bf_alerts})} IP auraient été bannies et environ "
                 f"{fmt_int(avoided)} échecs ({fmt_pct(avoided_ratio)}) évités. Prévoir une liste "
                 "blanche (ignoreip) pour les sorties NAT de l'entreprise afin d'éviter de bloquer "
                 "des utilisateurs légitimes."],
            ]
        ),
        Paragraph(
            [Strong("Mesures complémentaires. "),
             f"{fmt_int(scans)} connexions sans identification SSH (scans) et {fmt_int(dns)} sources "
             "au DNS inverse incohérent montrent que le service est activement sondé : ne pas l'exposer "
             "directement à Internet (VPN ou bastion, filtrage par pare-feu), et surveiller en continu "
             "(mode --follow de cet outil ou envoi vers un SIEM)."]
        ),
    )


def write_reports(result: AnalysisResult, output_dir: Path) -> tuple[Path, Path]:
    doc = build_document(result)
    md_path = output_dir / REPORT_MD
    html_path = output_dir / REPORT_HTML
    md_path.write_text(render_markdown(doc), encoding="utf-8")
    html_path.write_text(render_html(doc), encoding="utf-8")
    return md_path, html_path


def console_summary(result: AnalysisResult) -> list[str]:
    """Résumé texte pour la console."""
    p, s = result.parser_stats, result.stats
    sev = _severity_counts(result.alerts)
    lines = [
        f"Fichier          : {result.log_name} ({fmt_size(result.file_size)})",
        f"SHA-256          : {result.sha256_before}"
        + ("  [intégrité OK]" if result.integrity_ok else "  [MODIFIÉ PENDANT L'ANALYSE]"),
        f"Période          : {fmt_dt(s.period_start)} -> {fmt_dt(s.period_end)}",
        f"Lignes           : {p.lines_read} lues, {p.lines_recognized} reconnues, "
        f"{p.lines_ignored} ignorées (dont {p.lines_malformed} mal formées)",
        f"Échecs           : {s.total_failures} depuis {s.distinct_failing_ips} IP "
        f"({fmt_pct(s.invalid_ratio)} sur utilisateurs invalides)",
        f"Alertes          : {len(result.alerts)} ("
        + ", ".join(f"{s_.name} {sev[s_]}" for s_ in sorted(Severity, reverse=True)) + ")",
    ]
    for alert in result.alerts[:15]:
        lines.append(
            f"  [{alert.severity.name:<8}] {alert.rule:<16} {alert.ip:<16} "
            f"{alert.event_count:>5} évén.  {alert.start:%H:%M:%S}-{alert.end:%H:%M:%S} "
            f"({format_duration(alert.end - alert.start)})"
        )
    if len(result.alerts) > 15:
        lines.append(f"  ... {len(result.alerts) - 15} autres alertes dans le rapport")
    if result.ml_alerts is not None:
        lines.append(f"IsolationForest  : {len(result.ml_alerts)} IP atypiques")
    elif result.ml_error:
        lines.append(f"IsolationForest  : {result.ml_error}")
    return lines
