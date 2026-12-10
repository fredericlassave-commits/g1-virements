"""Envoi de courriels : invitations et réinitialisation de mot de passe.

Aucune dépendance externe : `smtplib` + `email.message.EmailMessage` de la
bibliothèque standard. La configuration vient de l'environnement, alimenté par
`docker-compose.yml` (variables `SMTP_*` fournies par le fichier `.env`).

Deux modes, pilotés par `SMTP_SECURE` :
  - `true`  → SSL implicite (SMTPS), port 465 en pratique ;
  - `false` → STARTTLS, port 587 en pratique.

⚠️ `config()` renvoie le mot de passe : ne jamais journaliser son résultat.
"""
from __future__ import annotations

import os
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid

SERVICE_TITLE = "Ğ1 Virements"


class MailError(RuntimeError):
    """Échec d'envoi : configuration absente, réseau, authentification, TLS…"""


def _truthy(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on", "oui")


def config() -> dict[str, object]:
    """Configuration SMTP courante (contient le mot de passe : ne pas afficher)."""
    sender = (os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER") or "").strip()
    return {
        "host": (os.environ.get("SMTP_HOST") or "").strip(),
        "port": int((os.environ.get("SMTP_PORT") or "465").strip() or 465),
        "secure": _truthy(os.environ.get("SMTP_SECURE"), default=True),
        "user": (os.environ.get("SMTP_USER") or "").strip(),
        "password": os.environ.get("SMTP_PASSWORD") or "",
        "sender": sender,
    }


def configured() -> bool:
    cfg = config()
    return bool(cfg["host"] and cfg["sender"] and cfg["user"] and cfg["password"])


def describe() -> dict[str, object]:
    """Résumé SANS secret, pour les journaux et `/api/system`."""
    cfg = config()
    return {
        "configured": configured(),
        "host": cfg["host"],
        "port": cfg["port"],
        "secure": cfg["secure"],
        "sender": cfg["sender"],
    }


def send(to: str, subject: str, body: str, *, reply_to: str | None = None) -> None:
    """Envoie un courriel texte. Lève `MailError` en cas d'échec."""
    cfg = config()
    if not configured():
        raise MailError(
            "SMTP non configuré (SMTP_HOST, SMTP_USER, SMTP_PASSWORD et SMTP_FROM requis)."
        )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = formataddr((SERVICE_TITLE, str(cfg["sender"])))
    message["To"] = to
    if reply_to:
        message["Reply-To"] = reply_to
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain="g1-virements")
    message.set_content(body)

    timeout = 20
    try:
        if cfg["secure"]:
            context = ssl.create_default_context()
            with smtplib.SMTP_SSL(
                str(cfg["host"]), int(cfg["port"]), timeout=timeout, context=context
            ) as smtp:
                smtp.login(str(cfg["user"]), str(cfg["password"]))
                smtp.send_message(message)
        else:
            with smtplib.SMTP(str(cfg["host"]), int(cfg["port"]), timeout=timeout) as smtp:
                smtp.ehlo()
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo()
                smtp.login(str(cfg["user"]), str(cfg["password"]))
                smtp.send_message(message)
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise MailError(f"{type(exc).__name__}: {exc}") from exc


# ── Corps des messages (texte brut, sans HTML : rien à charger côté client) ──
def invitation_message(link: str, expires_hours: int = 48) -> tuple[str, str]:
    subject = f"{SERVICE_TITLE} — invitation à créer votre compte"
    body = (
        f"Bonjour,\n\n"
        f"Un compte vous est proposé sur le service {SERVICE_TITLE} "
        f"(virements automatiques en Ğ1).\n\n"
        f"Pour créer votre compte, ouvrez ce lien :\n{link}\n\n"
        f"Ce lien est personnel, valable {expires_hours} heures et à usage unique :\n"
        f"vous y choisirez votre identifiant et votre mot de passe. Un portefeuille\n"
        f"Ğ1 vous sera attribué automatiquement à la création.\n\n"
        f"Si vous n'êtes pas à l'origine de cette demande, ignorez simplement ce\n"
        f"message : aucun compte ne sera créé.\n\n"
        f"— {SERVICE_TITLE}\n"
    )
    return subject, body


def reset_message(link: str, username: str, expires_minutes: int = 60) -> tuple[str, str]:
    subject = f"{SERVICE_TITLE} — réinitialisation de votre mot de passe"
    body = (
        f"Bonjour {username},\n\n"
        f"Une réinitialisation de mot de passe a été demandée pour votre compte\n"
        f"{SERVICE_TITLE}.\n\n"
        f"Pour choisir un nouveau mot de passe, ouvrez ce lien :\n{link}\n\n"
        f"Ce lien est valable {expires_minutes} minutes et à usage unique.\n\n"
        f"Si vous n'êtes pas à l'origine de cette demande, ignorez ce message :\n"
        f"votre mot de passe actuel reste inchangé.\n\n"
        f"— {SERVICE_TITLE}\n"
    )
    return subject, body
