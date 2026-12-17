"""Moteur des virements récurrents : échéances, exécution, journalisation.

⚠️ `EXECUTION_MODE=dry_run` (défaut) : AUCUN ĞT n'est transféré, on contrôle le
solde et on journalise une simulation. Passer à `live` est une décision explicite.
"""
from __future__ import annotations

import json
import os
import re
from datetime import date, datetime, timedelta
from zoneinfo import ZoneInfo

import crypto
import db
import nodes
import substrate
import ud_value
from g1cli import G1CliError, MILLIUD_PER_CENTIUD

EXECUTION_MODE = os.environ.get("EXECUTION_MODE", "dry_run").strip().lower()
# Symbole de la monnaie du réseau courant : « Ğ1 » sur mainnet, « ĞT » sur ĞTest.
# Les messages journalisés en base (executions.message) emploient ce symbole.
COIN = ("Ğ1" if os.environ.get("G1_NETWORK", "gtest").strip().lower() in ("g1", "mainnet")
        else "ĞT")
SUPPORTS_COMMENT = os.environ.get("G1CLI_COMMENT", "0") == "1"
# Backend d'envoi des virements :
#   `cli`    (défaut) — Ğ1cli, comportement historique, aucun mémo on-chain ;
#   `native`          — substrate-interface, lot ATOMIQUE
#                       Utility.batch_all(transfert + System.remark_with_event),
#                       le libellé étant alors inscrit ON-CHAIN (donc public).
# Voir app/substrate.py. Retour arrière : remettre `cli` + recréer le conteneur.
TRANSFER_BACKEND = os.environ.get("TRANSFER_BACKEND", "cli").strip().lower()
# En dry_run uniquement : faire valider la signature par le nœud
# (`payment_queryInfo`) SANS rien diffuser. 0 = simulation purement locale.
PREFLIGHT_ON_DRY_RUN = os.environ.get("DRY_RUN_PREFLIGHT", "0") == "1"
# Dépôt existentiel : un compte ne peut exister qu'avec au moins ce montant.
# Constaté sur ĞTest le 09/12/2026 (100 centimes = 1.00 ĞT).
EXISTENTIAL_DEPOSIT = int(os.environ.get("EXISTENTIAL_DEPOSIT", "100"))
LOOKBACK_DAYS = 400

_JOURS = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]
_MOIS_FR = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet",
            "août", "septembre", "octobre", "novembre", "décembre"]

# Fuseau de référence pour les balises dynamiques du libellé.
PARIS = ZoneInfo("Europe/Paris")


def g1cli():
    """Client Ğ1cli : le nœud RPC est résolu à CHAQUE appel (roue de secours)."""
    return nodes.make_cli()


# ── Échéances ───────────────────────────────────────────────────────────────
def is_due(transfer, day: date) -> bool:
    start = date.fromisoformat(transfer["start_date"])
    if day < start:
        return False
    end = transfer["end_date"]
    if end and day > date.fromisoformat(end):
        return False
    p = transfer["periodicity"]
    if p == "monthly":
        return day.day == min(int(transfer["day_of_month"] or 1), 28)
    if p == "weekly":
        wd = transfer["weekday"]
        return day.weekday() == (int(wd) if wd is not None else 0)
    if p == "daily":
        n = int(transfer["every_n_days"] or 1)
        return n > 0 and (day - start).days % n == 0
    return False


def next_due(transfer, today: date) -> date | None:
    for offset in range(LOOKBACK_DAYS):
        candidate = today + timedelta(days=offset)
        if is_due(transfer, candidate):
            return candidate
    return None


def describe(transfer) -> str:
    p = transfer["periodicity"]
    if p == "monthly":
        return f"mensuel le {min(int(transfer['day_of_month'] or 1), 28)}"
    if p == "weekly":
        wd = int(transfer["weekday"] if transfer["weekday"] is not None else 0)
        return f"hebdomadaire ({_JOURS[wd % 7]})"
    if p == "daily":
        return f"tous les {int(transfer['every_n_days'] or 1)} jour(s)"
    return p


def format_amount(amount: int | None, unit: str | None) -> str:
    if amount is None:
        return "—"
    if unit == "ud":
        return f"{amount / 100:.2f} DU"
    return f"{amount / 100:.2f} {COIN}"


# ── Balises dynamiques du libellé ───────────────────────────────────────────
# Le modèle est stocké TEL QUEL dans `transfers.label` ; il n'est résolu qu'au
# moment de l'exécution, et le résultat est conservé dans `executions.label`
# (ainsi que dans le `--comment` transmis à Ğ1cli sur Ğ1 mainnet).
LABEL_TAGS: dict[str, str] = {
    "date": "date du jour, JJ/MM/AAAA",
    "heure": "heure d'exécution, HH:MM",
    "jour": "jour du mois, JJ",
    "jour_semaine": "nom du jour (lundi…dimanche)",
    "mois": "nom du mois en français (janvier…)",
    "mois_num": "numéro du mois, 01 à 12",
    "annee": "année sur 4 chiffres, AAAA",
    "echeance": "date d'échéance prévue, JJ/MM/AAAA",
}

_TAG_RE = re.compile(r"\{([a-z_]+)\}")


def resolve_label(template: str | None, due: date | None = None, *,
                  now: datetime | None = None) -> str | None:
    """Remplace les balises `{…}` d'un libellé par leur valeur à l'exécution.

    Dates et heures sont exprimées en **heure de Paris** (Europe/Paris).
    `{echeance}` vaut l'échéance prévue (`due`), les autres balises l'instant
    d'exécution (`now`, par défaut maintenant). Toute balise **inconnue** est
    laissée intacte : aucune erreur n'est levée.
    """
    if not template:
        return template
    moment = now.astimezone(PARIS) if now else datetime.now(PARIS)
    deadline = due or moment.date()
    values = {
        "date": moment.strftime("%d/%m/%Y"),
        "heure": moment.strftime("%H:%M"),
        "jour": moment.strftime("%d"),
        "jour_semaine": _JOURS[moment.weekday()],
        "mois": _MOIS_FR[moment.month - 1],
        "mois_num": moment.strftime("%m"),
        "annee": moment.strftime("%Y"),
        "echeance": deadline.strftime("%d/%m/%Y"),
    }
    return _TAG_RE.sub(lambda m: values.get(m.group(1), m.group(0)), template)


# ── Traitement d'une échéance ───────────────────────────────────────────────
def _record(conn, transfer_id, due, status, *, amount=None, unit=None, tx_hash=None,
            message=None, balance=None, source="scheduler", label=None) -> None:
    conn.execute(
        "INSERT INTO executions (transfer_id, due_date, status, amount, unit, tx_hash,"
        " message, balance_before, executed_at, trigger_source, label)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (transfer_id, due, status, amount, unit, tx_hash, message, balance,
         db.now_iso(), source, label),
    )


def _process(conn, t, day: date, dry_run: bool, trigger: str) -> dict:
    """Traite UN virement pour l'échéance `day`. Retourne {status, message}."""
    due = day.isoformat()
    tid = t["id"]
    # Libellé résolu UNE fois par exécution : les balises sont remplacées par
    # les valeurs du moment (heure de Paris) et l'échéance prévue.
    label = resolve_label(t["label"], day)

    if conn.execute(
        "SELECT 1 FROM executions WHERE transfer_id = ? AND due_date = ? AND status = 'ok'",
        (tid, due),
    ).fetchone():
        return {"status": "already_done", "message": "déjà exécuté pour cette échéance"}

    max_occ = t["max_occurrences"]
    if max_occ:
        done = conn.execute(
            "SELECT COUNT(*) AS n FROM executions WHERE transfer_id = ?"
            " AND status IN ('ok','dry_run')", (tid,)
        ).fetchone()["n"]
        if done >= int(max_occ):
            msg = f"limite de {max_occ} occurrence(s) atteinte"
            _record(conn, tid, due, "skipped", message=msg, source=trigger, label=label)
            return {"status": "skipped", "message": msg}

    amount, unit = int(t["amount"]), t["unit"]
    keep_alive = bool(t["keep_alive"])
    # Solde de référence du pré-contrôle, selon la préservation demandée :
    #   - `keep_alive` ⇒ `Preservation::Preserve` : le compte doit rester vivant
    #     (dépôt existentiel préservé) ⇒ plafond = **solde transférable** ;
    #   - sinon ⇒ `Preservation::Expendable` : le compte peut être vidé (mort
    #     autorisée) ⇒ plafond = **solde total** — on vérifie simplement que le
    #     solde restant ne devient pas négatif.
    # ⚠️ `total_balance` inclut d'éventuels fonds **réservés** (non dépensables) :
    # pour les portefeuilles de ce service (aucun fonds réservé) il vaut le solde
    # libre. En cas de divergence, le runtime reste seul juge.
    balance = None
    try:
        info = g1cli().balance(t["wallet_address"])
        if isinstance(info, dict):
            field = "transferable_balance" if keep_alive else "total_balance"
            if field in info:
                balance = int(info[field])
    except G1CliError as exc:
        msg = f"solde indisponible : {exc}"
        _record(conn, tid, due, "error", amount=amount, unit=unit, message=msg,
                source=trigger, label=label)
        return {"status": "error", "message": msg}

    # Contrôle de solde en ĞT (directement fiable).
    if unit == "g1" and balance is not None and balance < amount:
        msg = (f"solde insuffisant : {balance / 100:.2f} {COIN} disponibles "
               f"< {amount / 100:.2f} {COIN} requis")
        _record(conn, tid, due, "insufficient", amount=amount, unit=unit,
                balance=balance, message=msg, source=trigger, label=label)
        return {"status": "insufficient", "message": msg}

    # Contrôle de solde pour le DU : l'équivalent en ĞT dépend du DU courant
    # (`value_milliUD × UD / 1000`, cf. pallet universal-dividend). On lit le DU
    # on-chain ; s'il est illisible (RPC absent — cas Ğ1 mainnet), on ne
    # pré-contrôle pas et le runtime reste seul juge.
    if unit == "ud" and balance is not None:
        # Le DU est lu sur le NŒUD ACTIF (roue de secours) : sur Ğ1 mainnet il
        # n'existe pas de pont RPC local, la lecture passe donc par le nœud
        # public retenu. Illisible ⇒ pas de pré-contrôle, le runtime juge.
        ud = ud_value.current_ud_centimes(nodes.rpc_url())
        if ud:
            required = amount * MILLIUD_PER_CENTIUD * ud // 1000
            if balance < required:
                msg = (f"solde insuffisant : {balance / 100:.2f} {COIN} disponibles "
                       f"< {required / 100:.2f} {COIN} requis ({amount / 100:.2f} DU, "
                       f"DU = {ud / 100:.2f} {COIN})")
                _record(conn, tid, due, "insufficient", amount=amount, unit=unit,
                        balance=balance, message=msg, source=trigger, label=label)
                return {"status": "insufficient", "message": msg}

    # Un compte neuf ne peut pas exister avec moins que le dépôt existentiel :
    # le runtime rejetterait la transaction (« Account cannot exist with the
    # funds that would be given »). On l'annonce au lieu de la soumettre.
    if unit == "g1" and amount < EXISTENTIAL_DEPOSIT:
        try:
            dest_total = int(g1cli().balance(t["recipient"]).get("total_balance", 0))
        except (G1CliError, AttributeError, TypeError, ValueError):
            dest_total = None
        if dest_total == 0:
            msg = (f"destinataire jamais crédité : il doit recevoir au moins "
                   f"{EXISTENTIAL_DEPOSIT / 100:.2f} {COIN} (dépôt existentiel), "
                   f"or {amount / 100:.2f} {COIN} est prévu")
            _record(conn, tid, due, "below_deposit", amount=amount, unit=unit,
                    balance=balance, message=msg, source=trigger, label=label)
            return {"status": "below_deposit", "message": msg}

    if dry_run:
        detail = ""
        # Pré-vol OPT-IN : on signe réellement le lot et on le fait valider par le
        # nœud (`payment_queryInfo` vérifie TOUTES les signed extensions, dont
        # CheckMetadataHash) sans rien diffuser. C'est le meilleur filet avant de
        # passer en `live`.
        if TRANSFER_BACKEND == "native" and PREFLIGHT_ON_DRY_RUN:
            try:
                seed = crypto.decrypt(t["seed_encrypted"]).decode()
                info = nodes.with_failover(
                    lambda url: substrate.preflight(
                        url, seed, t["wallet_address"], t["recipient"], amount,
                        unit, keep_alive, label),
                    error_class=substrate.NativeTransferError,
                )
                detail = (f" ; signature validée par le nœud ({info['size']} o, "
                          f"frais {int(info['fee']) / 100:.2f} {COIN})")
            except Exception as exc:  # noqa: BLE001 — on journalise le refus
                msg = f"simulation : pré-vol natif refusé — {exc}"
                _record(conn, tid, due, "error", amount=amount, unit=unit,
                        balance=balance, message=msg, source=trigger, label=label)
                return {"status": "error", "message": msg}
        msg = f"simulation : aucun {COIN} transféré{detail}"
        _record(conn, tid, due, "dry_run", amount=amount, unit=unit, balance=balance,
                message=msg, source=trigger, label=label)
        return {"status": "dry_run", "message": msg}

    try:
        seed = crypto.decrypt(t["seed_encrypted"]).decode()
        if TRANSFER_BACKEND == "native":
            # URL résolue par la roue de secours ; le nœud qui a réellement servi
            # est mémorisé par `with_failover` (affichage, /api/system).
            result = nodes.with_failover(
                lambda url: substrate.transfer_with_remark(
                    url, seed, t["wallet_address"], t["recipient"], amount, unit,
                    keep_alive=keep_alive, label=label),
                error_class=substrate.NativeTransferError,
            )
        else:
            result = g1cli().transfer(
                seed, t["recipient"], amount, use_ud=(unit == "ud"),
                keep_alive=keep_alive,
                comment=(label if SUPPORTS_COMMENT else None),
            )
        tx_hash = None
        if isinstance(result, dict):
            tx_hash = (result.get("tx_hash") or result.get("extrinsic_hash")
                       or result.get("hash"))
        raw = json.dumps(result, ensure_ascii=False)[:400] if result is not None else None
        _record(conn, tid, due, "ok", amount=amount, unit=unit, tx_hash=tx_hash,
                balance=balance,
                message=(None if tx_hash else f"réponse du client : {raw}"),
                source=trigger, label=label)
        return {"status": "ok",
                "message": (f"transféré via {TRANSFER_BACKEND} "
                            f"(tx {tx_hash or 'sans hash retourné'})")}
    except (G1CliError, substrate.NativeTransferError, ValueError) as exc:
        _record(conn, tid, due, "error", amount=amount, unit=unit, balance=balance,
                message=str(exc), source=trigger, label=label)
        return {"status": "error", "message": str(exc)}


def run_due_transfers(*, today: date | None = None, dry_run: bool | None = None,
                      trigger: str = "scheduler") -> dict:
    """Traite toutes les échéances du jour."""
    day = today or date.today()
    if dry_run is None:
        dry_run = EXECUTION_MODE != "live"
    summary = {"date": day.isoformat(), "mode": "dry_run" if dry_run else "live",
               "trigger": trigger, "due": 0, "results": []}
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT t.*, w.address AS wallet_address, w.seed_encrypted, u.username"
            " FROM transfers t"
            " JOIN wallets w ON w.user_id = t.user_id"
            " JOIN users  u ON u.id = t.user_id"
            " WHERE t.is_active = 1"
        ).fetchall()
        for t in rows:
            if not is_due(t, day):
                continue
            summary["due"] += 1
            res = _process(conn, t, day, dry_run, trigger)
            summary["results"].append({"transfer": t["id"], "recipient": t["recipient"],
                                       **res})
        counts: dict[str, int] = {}
        for r in summary["results"]:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        summary["counts"] = counts
        db.audit(conn, trigger, f"run_{summary['mode']}",
                 f"date={day.isoformat()} " + " ".join(f"{k}={v}" for k, v in counts.items()))
    return summary


def run_single(transfer_id: int, *, dry_run: bool = True, force: bool = False,
               trigger: str = "manual", day: date | None = None) -> dict:
    """Simule/exécute UN virement, éventuellement hors échéance (`force`)."""
    day = day or date.today()
    with db.connect() as conn:
        t = conn.execute(
            "SELECT t.*, w.address AS wallet_address, w.seed_encrypted, u.username"
            " FROM transfers t"
            " JOIN wallets w ON w.user_id = t.user_id"
            " JOIN users  u ON u.id = t.user_id"
            " WHERE t.id = ?", (transfer_id,)
        ).fetchone()
        if not t:
            return {"status": "not_found", "message": "virement introuvable"}
        if not force and not is_due(t, day):
            return {"status": "not_due", "message": "aucune échéance aujourd'hui"}
        res = _process(conn, t, day, dry_run, trigger)
        db.audit(conn, trigger, f"single_{'dry_run' if dry_run else 'live'}",
                 f"transfer={transfer_id} status={res['status']}")
    return res


# ── Planification quotidienne ───────────────────────────────────────────────
_scheduler = None


def start_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        return
    from apscheduler.schedulers.asyncio import AsyncIOScheduler
    from apscheduler.triggers.cron import CronTrigger

    hour = int(os.environ.get("SCHEDULE_HOUR", "8"))
    _scheduler = AsyncIOScheduler()
    _scheduler.add_job(run_due_transfers, CronTrigger(hour=hour, minute=0),
                       id="daily_transfers", replace_existing=True,
                       kwargs={"trigger": "scheduler"})
    _scheduler.start()
    print(f"[scheduler] tick quotidien à {hour:02d}:00 — mode {EXECUTION_MODE}", flush=True)


def scheduler_status() -> dict:
    if _scheduler is None:
        return {"running": False, "mode": EXECUTION_MODE}
    return {"running": True, "mode": EXECUTION_MODE,
            "jobs": [{"id": j.id,
                      "next_run": j.next_run_time.isoformat() if j.next_run_time else None}
                     for j in _scheduler.get_jobs()]}
