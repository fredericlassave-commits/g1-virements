"""Service multi-utilisateurs de virements automatiques Ğ1.

Étape 2 : authentification, comptes et portefeuilles.
⚠️ Aucun virement n'est exécuté à ce stade.
"""
from __future__ import annotations

import asyncio
import hmac
import os
import re
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator
from urllib.parse import quote

import segno
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import auth
import crypto
import db
import mailer
import nodes
import rpc_bridge
from g1cli import G1CliError

APP_VERSION = "1.0.0-g1"
SERVICE_NAME = "g1-virements"

# Préfixe public lorsque le service est publié sous un sous-chemin
# (Tailscale Funnel `--set-path=/virements`). Vide en accès direct.
BASE_PATH = os.environ.get("BASE_PATH", "").rstrip("/")

# URL publique ABSOLUE utilisée dans les liens envoyés par courriel. Elle
# contient déjà le préfixe public (`https://…/virements`) ; vide ⇒ liens
# relatifs (mode développement).
PUBLIC_BASE_URL = (os.environ.get("PUBLIC_BASE_URL") or "").rstrip("/")

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

# Client Ğ1cli : le nœud RPC est résolu à CHAQUE appel par la roue de secours
# (`app/nodes.py`) — liste ordonnée, cache court et bascule automatique sur
# échec réseau. Aucune connexion n'est ouverte ici.
g1cli = nodes.make_cli()

# Libellés du réseau courant : le service est identique sur ĞTest et sur Ğ1
# mainnet, seuls le binaire (choisi par G1_NETWORK) et ces libellés changent.
NETWORK_NAME = os.environ.get("G1_NETWORK", "gtest").strip().lower()
NETWORK_SHORT = "Ğ1" if NETWORK_NAME in ("g1", "mainnet") else "ĞTest"
COIN = "Ğ1" if NETWORK_NAME in ("g1", "mainnet") else "ĞT"

_system_cache: dict[str, object] = {"at": 0.0, "value": None}
SYSTEM_TTL = 30.0
_balance_cache: dict[str, tuple[float, object]] = {}
BALANCE_TTL = 60.0


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def _current_user(request: Request) -> dict | None:
    return auth.read_session(request.cookies.get(auth.SESSION_COOKIE))


def _csrf_ok(user: dict, token: str) -> bool:
    return bool(token) and hmac.compare_digest(str(user.get("csrf", "")), token)


def _ctx(request: Request, user: dict | None, **extra: object) -> dict:
    base = {"request": request, "base": BASE_PATH, "version": APP_VERSION,
            "user": user, "service": SERVICE_NAME,
            "network": NETWORK_SHORT, "coin": COIN,
            # Nœud actif SANS sonde : `cached_url()` ne lit que le cache mémoire.
            "node": nodes.cached_url() or (os.environ.get("RPC_URL") or "")}
    base.update(extra)
    return base


def _cached_balance(address: str) -> object:
    now = time.time()
    hit = _balance_cache.get(address)
    if hit and now - hit[0] < BALANCE_TTL:
        return hit[1]
    value = g1cli.balance(address)
    _balance_cache[address] = (now, value)
    return value


def _create_wallet(conn, user_id: int, label: str) -> str:
    """Génère un seed localement, dérive l'adresse, stocke le seed chiffré."""
    seed = crypto.generate_seed()
    address = g1cli.derive_address(seed)
    conn.execute(
        "INSERT INTO wallets (user_id, address, label, seed_encrypted, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (user_id, address, label, crypto.encrypt(seed.encode()), _now()),
    )
    return address


# ══════════════════════════════════════════════════════════════════════════
# Invitations par e-mail et réinitialisation de mot de passe
# ══════════════════════════════════════════════════════════════════════════
INVITATION_TTL_HOURS = 48
RESET_TTL_HOURS = 1
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")


def _absolute_url(path: str) -> str:
    """URL publique d'une route interne, préfixe public et hôte compris."""
    if not path.startswith("/"):
        path = "/" + path
    if PUBLIC_BASE_URL:
        return PUBLIC_BASE_URL + path
    return f"{BASE_PATH}{path}"


def _rate_limited(request: Request, scope: str, limit: int, window: float) -> bool:
    """True si la limite de débit est franchie pour (route, IP)."""
    return auth.rate_limit(scope, _client_ip(request), limit, window)


def _create_invitation(conn, email: str, actor: str, role: str = "user") -> tuple[str, int]:
    """Insère une invitation (48 h) et retourne (jeton EN CLAIR, id).

    Le jeton n'est pas stocké : seule son empreinte SHA-256 l'est.
    """
    token = auth.new_token()
    cur = conn.execute(
        "INSERT INTO invitations (token_hash, email, role, created_at, expires_at, created_by)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (auth.hash_token(token), email, role, db.now_iso(),
         db.iso_after(INVITATION_TTL_HOURS), actor),
    )
    return token, int(cur.lastrowid)


def _load_invitation(conn, token: str):
    """Invitation utilisable (non utilisée, non révoquée, non expirée) ou None."""
    if not token or not token.strip():
        return None
    row = conn.execute(
        "SELECT * FROM invitations WHERE token_hash = ?", (auth.hash_token(token.strip()),)
    ).fetchone()
    if not row or row["used_at"] or row["revoked_at"] or db.is_expired(row["expires_at"]):
        return None
    return row


def _load_reset(conn, token: str):
    """Demande de réinitialisation valide (usage unique, 1 h, compte actif)."""
    if not token or not token.strip():
        return None
    row = conn.execute(
        "SELECT r.*, u.username, u.is_active FROM password_resets r"
        " JOIN users u ON u.id = r.user_id WHERE r.token_hash = ?",
        (auth.hash_token(token.strip()),),
    ).fetchone()
    if not row or row["used_at"] or db.is_expired(row["expires_at"]) or not row["is_active"]:
        return None
    return row


def _invitation_state(row) -> str:
    if row["used_at"]:
        return "utilisée"
    if row["revoked_at"]:
        return "révoquée"
    if db.is_expired(row["expires_at"]):
        return "expirée"
    return "en attente"


def _render_public(request: Request, template: str, status_code: int = 200,
                   **extra: object) -> HTMLResponse:
    """Rend un gabarit accessible sans session (register, mot de passe oublié…)."""
    return templates.TemplateResponse(
        request, template, _ctx(request, None, **extra), status_code=status_code
    )


def _bootstrap_admin() -> None:
    """Crée l'admin et son portefeuille au tout premier démarrage."""
    with db.connect() as conn:
        if conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]:
            return
        username = os.environ.get("ADMIN_USERNAME", "frederic")
        generated = not os.environ.get("ADMIN_PASSWORD")
        password = os.environ.get("ADMIN_PASSWORD") or auth.generate_password()
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role, is_active, created_at)"
            " VALUES (?, ?, 'admin', 1, ?)",
            (username, auth.hash_password(password), _now()),
        )
        address = _create_wallet(conn, cur.lastrowid, "Portefeuille principal")
        db.audit(conn, username, "admin_bootstrap", f"wallet={address}")
        if generated:
            print("=" * 74, flush=True)
            print(f"[INIT] Compte administrateur créé : {username}", flush=True)
            print(f"[INIT] Mot de passe initial       : {password}", flush=True)
            print("[INIT] Notez-le : il ne sera plus jamais affiché.", flush=True)
            print("=" * 74, flush=True)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    db.init_db()
    # Amorce la liste des nœuds depuis `RPC_NODES` au premier démarrage
    # (idempotent : une liste ajustée depuis l'interface n'est pas écrasée).
    nodes.seed_from_env()
    asyncio.create_task(rpc_bridge.serve())
    await asyncio.sleep(0)
    await asyncio.to_thread(_bootstrap_admin)
    try:
        sched.start_scheduler()
    except Exception as exc:  # le service doit rester disponible même sans planificateur
        print(f"[scheduler] démarrage impossible : {exc}", flush=True)
    yield


app = FastAPI(
    title="Ğ1 Virements", version=APP_VERSION,
    docs_url=None, redoc_url=None, lifespan=lifespan,
)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")


# ── En-têtes de sécurité (service destiné à être exposé publiquement) ───────
# `frame-ancestors` autorise le cadrage par un tableau de bord externe :
# on n'utilise donc PAS `X-Frame-Options`, qui le casserait.
# HSTS est volontairement absent : un domaine partagé avec d'autres services ne
# doit pas se voir imposer une politique HSTS par l'un d'eux.
FRAME_ANCESTORS = os.environ.get("CSP_FRAME_ANCESTORS", "http://localhost:8123")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=(), payment=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self'; "
        "script-src 'self'; "
        "connect-src 'self'; "
        "form-action 'self'; "
        "base-uri 'none'; "
        "object-src 'none'; "
        "frame-ancestors 'self' " + FRAME_ANCESTORS
    ),
}


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        response.headers.setdefault(key, value)
    return response


@app.middleware("http")
async def _strip_base_path(request: Request, call_next):
    """Rend le service indifférent au préfixe public.

    Selon la configuration du proxy (Tailscale Funnel `--set-path=/virements`),
    le préfixe peut être **conservé** ou **retiré** avant d'atteindre
    l'application. On l'accepte dans les deux cas : s'il est présent, on le
    retire du chemin interne. Les liens et redirections générés, eux, incluent
    toujours `BASE_PATH` afin que le navigateur reste sous le bon préfixe.
    """
    if BASE_PATH:
        path = request.scope.get("path", "")
        if path == BASE_PATH:
            request.scope["path"] = "/"
        elif path.startswith(BASE_PATH + "/"):
            request.scope["path"] = path[len(BASE_PATH):]
    return await call_next(request)


# ── Sondes (hors préfixe, pour HA et le healthcheck Docker) ─────────────────
@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": APP_VERSION}


# ── Fence « hôte local » pour les points d'information technique ────────────
# ⚠️ Tailscale Funnel/serve proxifie depuis la loopback : `request.client.host`
# vaut TOUJOURS 127.0.0.1, y compris pour une requête venue d'Internet. Le
# filtrage par IP est donc inopérant — on s'appuie sur l'en-tête Host, qui lui
# conserve le nom d'origine (même approche que la fence de DSH, §11.17).
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _is_loopback_request(request: Request) -> bool:
    host = (request.headers.get("host") or "").strip().lower()
    if host.startswith("["):            # littéral IPv6 : [::1]:8086
        host = host.split("]", 1)[0][1:]
    else:
        host = host.rsplit(":", 1)[0]
    return host in _LOOPBACK_HOSTS


@app.get("/api/system")
def system_info(request: Request) -> dict[str, object]:
    # Exposé uniquement depuis l'hôte : détails d'implémentation interne.
    if not _is_loopback_request(request):
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    now = time.time()
    cached = _system_cache["value"]
    if cached is None or now - float(_system_cache["at"]) > SYSTEM_TTL:
        info: dict[str, object] = {"g1cli": None, "blockchain": None, "error": None}
        try:
            info["g1cli"] = g1cli.version()
            info["blockchain"] = g1cli.current_block()
        except G1CliError as exc:
            info["error"] = str(exc)
        _system_cache.update(value=info, at=now)
        cached = info
    return {
        "service": SERVICE_NAME, "version": APP_VERSION,
        "network": g1cli.network, "rpc_url": g1cli.rpc_url,
        # Roue de secours : nœud retenu et état de la liste (aucune sonde ici).
        "active_node": nodes.cached_url(),
        "nodes": nodes.summary(),
        "data_dir": str(Path(os.environ.get("DATA_DIR", "/data"))),
        "master_key_configured": bool(os.environ.get("MASTER_KEY")),
        "base_path": BASE_PATH or "/",
        "public_base_url": PUBLIC_BASE_URL or "",
        # Diagnostic SMTP SANS secret (hôte, port, expéditeur, état).
        "mail": mailer.describe(),
        "execution_mode": sched.EXECUTION_MODE,
        "scheduler": sched.scheduler_status(),
        **(cached or {}),
    }


# ── Authentification ────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    target = "/dashboard" if _current_user(request) else "/login"
    return RedirectResponse(f"{BASE_PATH}{target}", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request):
    if _current_user(request):
        return RedirectResponse(f"{BASE_PATH}/dashboard", status_code=303)
    return templates.TemplateResponse(request, "login.html", _ctx(request, None))


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request, username: str = Form(...), password: str = Form(...)
):
    ip = _client_ip(request)
    key = auth.throttle_key(ip, username)
    if auth.is_locked(key):
        return templates.TemplateResponse(
            request, "login.html",
            _ctx(request, None, error="Trop de tentatives échouées. Réessayez dans 15 minutes."),
            status_code=429,
        )
    with db.connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username.strip(),)
        ).fetchone()
        if not row or not row["is_active"] or not auth.verify_password(row["password_hash"], password):
            auth.record_failure(key)
            db.audit(conn, username.strip(), "login_failed", f"ip={ip}")
            return templates.TemplateResponse(
                request, "login.html",
                _ctx(request, None, error="Identifiants invalides."),
                status_code=401,
            )
        auth.clear_failures(key)
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (_now(), row["id"]))
        db.audit(conn, row["username"], "login_ok", f"ip={ip}")

    token, _csrf = auth.new_session(row["id"], row["username"], row["role"])
    response = RedirectResponse(f"{BASE_PATH}/dashboard", status_code=303)
    response.set_cookie(
        auth.SESSION_COOKIE, token, httponly=True, secure=True,
        samesite="lax", max_age=auth.SESSION_MAX_AGE, path="/",
    )
    return response


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    user = _current_user(request)
    if user and _csrf_ok(user, csrf):
        with db.connect() as conn:
            db.audit(conn, user["u"], "logout")
    response = RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return response


# ── Inscription par invitation (Option B) ───────────────────────────────────
# Le jeton reçu par courriel est à usage unique et expire en 48 h. L'invité
# choisit lui-même son identifiant et son mot de passe ; le portefeuille Ğ1 est
# généré automatiquement à la création du compte.
REGISTER_WINDOW = 900.0


@app.get("/register", response_class=HTMLResponse)
def register_form(request: Request, token: str = ""):
    if _current_user(request):
        return RedirectResponse(f"{BASE_PATH}/dashboard", status_code=303)
    if _rate_limited(request, "register", 20, REGISTER_WINDOW):
        return _render_public(
            request, "register.html", status_code=429, token="", email="",
            error="Trop de tentatives depuis cette adresse. Réessayez dans quelques minutes.",
        )
    with db.connect() as conn:
        invite = _load_invitation(conn, token)
    if not invite:
        return _render_public(
            request, "register.html", status_code=410, token="", email="",
            error="Ce lien d'invitation est invalide, expiré ou déjà utilisé.",
        )
    return _render_public(request, "register.html", token=token, email=invite["email"])


@app.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    token: str = Form(""),
    username: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
):
    if _rate_limited(request, "register_post", 10, REGISTER_WINDOW):
        return _render_public(
            request, "register.html", status_code=429, token=token, email="",
            error="Trop de tentatives. Réessayez dans quelques minutes.",
        )
    with db.connect() as conn:
        invite = _load_invitation(conn, token)
        if not invite:
            return _render_public(
                request, "register.html", status_code=410, token="", email="",
                error="Ce lien d'invitation est invalide, expiré ou déjà utilisé.",
            )
        email = invite["email"]
        username = username.strip()
        error = None
        if not USERNAME_RE.match(username):
            error = ("Identifiant invalide : 3 à 32 caractères — lettres, chiffres, "
                     "point, tiret ou souligné.")
        elif len(password) < 10:
            error = "Le mot de passe doit faire 10 caractères minimum."
        elif password != confirm:
            error = "Les deux mots de passe ne correspondent pas."
        elif conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            error = f"L'identifiant « {username} » est déjà pris."
        if error:
            return _render_public(request, "register.html", status_code=400,
                                  token=token, email=email, error=error)
        role = invite["role"] if invite["role"] in ("admin", "user") else "user"
        try:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active, email, created_at)"
                " VALUES (?, ?, ?, 1, ?, ?)",
                (username, auth.hash_password(password), role, email, _now()),
            )
            address = _create_wallet(conn, cur.lastrowid, "Portefeuille principal")
        except sqlite3.IntegrityError as exc:
            return _render_public(request, "register.html", status_code=409,
                                  token=token, email=email,
                                  error=f"Création impossible : {exc}")
        except G1CliError as exc:
            return _render_public(request, "register.html", status_code=503,
                                  token=token, email=email,
                                  error=f"Génération du portefeuille Ğ1 impossible : {exc}")
        conn.execute("UPDATE invitations SET used_at = ? WHERE id = ?",
                     (db.now_iso(), invite["id"]))
        db.audit(conn, username, "invitation_accepted",
                 f"email={email} role={role} wallet={address} invitation={invite['id']}")
    return _render_public(
        request, "login.html",
        notice=f"Compte « {username} » créé (adresse {address}). Vous pouvez vous connecter.",
    )


# ── « Mot de passe oublié ? » ───────────────────────────────────────────────
# Réponse TOUJOURS identique, que l'adresse existe ou non : pas d'énumération
# de comptes. Un seul lien actif à la fois par utilisateur.
FORGOT_WINDOW = 900.0
_RESET_GENERIC = (
    "Si un compte existe pour cette adresse, un courriel de réinitialisation "
    "vient d'être envoyé. Le lien est valable 1 heure."
)


@app.get("/forgot-password", response_class=HTMLResponse)
def forgot_form(request: Request):
    if _current_user(request):
        return RedirectResponse(f"{BASE_PATH}/dashboard", status_code=303)
    return _render_public(request, "forgot_password.html")


@app.post("/forgot-password", response_class=HTMLResponse)
def forgot_submit(request: Request, email: str = Form("")):
    if _rate_limited(request, "forgot", 5, FORGOT_WINDOW):
        return _render_public(
            request, "forgot_password.html", status_code=429,
            error="Trop de demandes depuis cette adresse. Réessayez dans 15 minutes.",
        )
    email = auth.normalize_email(email)
    ip = _client_ip(request)
    if auth.valid_email(email):
        with db.connect() as conn:
            row = conn.execute(
                "SELECT id, username, is_active FROM users WHERE lower(email) = ?", (email,)
            ).fetchone()
            if row and row["is_active"]:
                conn.execute(
                    "UPDATE password_resets SET used_at = ?"
                    " WHERE user_id = ? AND used_at IS NULL",
                    (db.now_iso(), row["id"]),
                )
                token = auth.new_token()
                conn.execute(
                    "INSERT INTO password_resets (user_id, token_hash, created_at, expires_at, ip)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (row["id"], auth.hash_token(token), db.now_iso(),
                     db.iso_after(RESET_TTL_HOURS), ip),
                )
                subject, body = mailer.reset_message(
                    _absolute_url(f"/reset-password?token={token}"), row["username"], 60
                )
                try:
                    mailer.send(email, subject, body)
                    db.audit(conn, row["username"], "password_reset_requested", f"ip={ip}")
                except mailer.MailError as exc:
                    db.audit(conn, email, "password_reset_mail_failed",
                             f"{type(exc).__name__}")
    return _render_public(request, "forgot_password.html", notice=_RESET_GENERIC)


@app.get("/reset-password", response_class=HTMLResponse)
def reset_form(request: Request, token: str = ""):
    if _rate_limited(request, "reset", 20, FORGOT_WINDOW):
        return _render_public(request, "reset_password.html", status_code=429, token="",
                              error="Trop de tentatives. Réessayez dans quelques minutes.")
    with db.connect() as conn:
        row = _load_reset(conn, token)
    if not row:
        return _render_public(
            request, "reset_password.html", status_code=410, token="",
            error="Ce lien de réinitialisation est invalide, expiré ou déjà utilisé.",
        )
    return _render_public(request, "reset_password.html", token=token, username=row["username"])


@app.post("/reset-password", response_class=HTMLResponse)
def reset_submit(
    request: Request,
    token: str = Form(""),
    password: str = Form(""),
    confirm: str = Form(""),
):
    if _rate_limited(request, "reset_post", 10, FORGOT_WINDOW):
        return _render_public(request, "reset_password.html", status_code=429, token=token,
                              error="Trop de tentatives. Réessayez dans quelques minutes.")
    with db.connect() as conn:
        row = _load_reset(conn, token)
        if not row:
            return _render_public(
                request, "reset_password.html", status_code=410, token="",
                error="Ce lien de réinitialisation est invalide, expiré ou déjà utilisé.",
            )
        error = None
        if len(password) < 10:
            error = "Le mot de passe doit faire 10 caractères minimum."
        elif password != confirm:
            error = "Les deux mots de passe ne correspondent pas."
        if error:
            return _render_public(request, "reset_password.html", status_code=400,
                                  token=token, username=row["username"], error=error)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                     (auth.hash_password(password), row["user_id"]))
        conn.execute("UPDATE password_resets SET used_at = ? WHERE id = ?",
                     (db.now_iso(), row["id"]))
        db.audit(conn, row["username"], "password_reset_done", f"ip={_client_ip(request)}")
    return _render_public(
        request, "login.html",
        notice="Mot de passe réinitialisé. Vous pouvez vous connecter avec le nouveau.",
    )


# ── Tableau de bord ─────────────────────────────────────────────────────────
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    with db.connect() as conn:
        wallet = conn.execute(
            "SELECT * FROM wallets WHERE user_id = ?", (user["uid"],)
        ).fetchone()
    balance = None
    balance_error = None
    if wallet:
        try:
            balance = _cached_balance(wallet["address"])
        except G1CliError as exc:
            balance_error = str(exc)
    qr = segno.make(wallet["address"]).svg_data_uri(scale=4) if wallet else None
    return templates.TemplateResponse(
        request, "dashboard.html",
        _ctx(request, user, wallet=wallet, balance=balance,
             balance_error=balance_error, qr=qr),
    )


@app.post("/wallet/export", response_class=HTMLResponse)
def wallet_export(
    request: Request, password: str = Form(...), csrf: str = Form(...)
):
    """Export du seed par son propriétaire, après ressaisie du mot de passe."""
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["uid"],)).fetchone()
        wallet = conn.execute(
            "SELECT * FROM wallets WHERE user_id = ?", (user["uid"],)
        ).fetchone()
        if not _csrf_ok(user, csrf):
            return templates.TemplateResponse(
                request, "dashboard.html",
                _ctx(request, user, wallet=wallet, error="Jeton CSRF invalide."),
                status_code=403,
            )
        if not auth.verify_password(row["password_hash"], password):
            db.audit(conn, user["u"], "seed_export_refused")
            return templates.TemplateResponse(
                request, "dashboard.html",
                _ctx(request, user, wallet=wallet, error="Mot de passe incorrect."),
                status_code=401,
            )
        seed = crypto.decrypt(wallet["seed_encrypted"]).decode()
        db.audit(conn, user["u"], "seed_exported", f"wallet={wallet['address']}")
    return templates.TemplateResponse(
        request, "dashboard.html",
        _ctx(request, user, wallet=wallet, revealed_seed=seed,
             notice="Seed affiché une seule fois. Conservez-le hors ligne."),
    )


# ── Administration ──────────────────────────────────────────────────────────
def _admin_guard(request: Request):
    user = _current_user(request)
    if not user:
        return None, RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if user["r"] != "admin":
        return None, HTMLResponse("Accès refusé : réservé à l'administrateur.", status_code=403)
    return user, None


def _render_users(request: Request, user: dict, **extra: object):
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT u.id, u.username, u.email, u.role, u.is_active, u.created_at,"
            "       u.last_login_at, w.address FROM users u"
            " LEFT JOIN wallets w ON w.user_id = u.id ORDER BY u.id"
        ).fetchall()
        invites = [
            {"row": r, "state": _invitation_state(r)}
            for r in conn.execute(
                "SELECT * FROM invitations ORDER BY id DESC LIMIT 50"
            ).fetchall()
        ]
    return templates.TemplateResponse(
        request, "users.html",
        _ctx(request, user, users=rows, invites=invites,
             pending=sum(1 for i in invites if i["state"] == "en attente"),
             mail=mailer.describe(), **extra),
    )


@app.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    return _render_users(request, user)


@app.post("/admin/users", response_class=HTMLResponse)
def admin_create_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    role: str = Form("user"),
    email: str = Form(""),
    csrf: str = Form(...),
):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_users(request, user, error="Jeton CSRF invalide.")
    username = username.strip()
    role = role if role in ("admin", "user") else "user"
    email = auth.normalize_email(email)
    if email and not auth.valid_email(email):
        return _render_users(request, user, error="Adresse e-mail invalide.")
    if len(username) < 3 or len(password) < 10:
        return _render_users(
            request, user,
            error="Identifiant : 3 caractères minimum ; mot de passe : 10 minimum.",
        )
    try:
        with db.connect() as conn:
            if email and conn.execute(
                "SELECT 1 FROM users WHERE lower(email) = ?", (email,)
            ).fetchone():
                return _render_users(request, user, error=f"L'adresse {email} est déjà utilisée.")
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, is_active, email, created_at)"
                " VALUES (?, ?, ?, 1, ?, ?)",
                (username, auth.hash_password(password), role, email or None, _now()),
            )
            address = _create_wallet(conn, cur.lastrowid, "Portefeuille principal")
            db.audit(conn, user["u"], "user_created", f"{username} role={role} wallet={address}")
    except Exception as exc:  # noqa: BLE001 — sqlite3.IntegrityError notamment
        if "UNIQUE" in str(exc):
            return _render_users(request, user, error=f"L'identifiant « {username} » existe déjà.")
        return _render_users(request, user, error=f"Échec de création : {exc}")
    return _render_users(
        request, user,
        notice=f"Utilisateur « {username} » créé — adresse {address}",
    )


@app.post("/admin/users/{user_id}/toggle", response_class=HTMLResponse)
def admin_toggle_user(
    request: Request, user_id: int, csrf: str = Form(...)
):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_users(request, user, error="Jeton CSRF invalide.")
    if user_id == user["uid"]:
        return _render_users(request, user, error="Impossible de désactiver votre propre compte.")
    with db.connect() as conn:
        row = conn.execute("SELECT username, is_active FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            return _render_users(request, user, error="Utilisateur introuvable.")
        new_state = 0 if row["is_active"] else 1
        conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
        db.audit(conn, user["u"], "user_toggled", f"{row['username']} active={new_state}")
    return _render_users(
        request, user,
        notice=f"Compte « {row['username']} » {'activé' if new_state else 'désactivé'}.",
    )


@app.post("/admin/invitations", response_class=HTMLResponse)
def admin_invite(
    request: Request,
    email: str = Form(""),
    role: str = Form("user"),
    csrf: str = Form(""),
):
    """Crée une invitation (48 h) et envoie le lien d'inscription par courriel."""
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_users(request, user, error="Jeton CSRF invalide.")
    email = auth.normalize_email(email)
    role = role if role in ("admin", "user") else "user"
    if not auth.valid_email(email):
        return _render_users(request, user, error="Adresse e-mail invalide.")
    with db.connect() as conn:
        if conn.execute("SELECT 1 FROM users WHERE lower(email) = ?", (email,)).fetchone():
            return _render_users(request, user, error=f"Un compte utilise déjà l'adresse {email}.")
        if conn.execute(
            "SELECT 1 FROM invitations WHERE lower(email) = ? AND used_at IS NULL"
            " AND revoked_at IS NULL AND expires_at > ?",
            (email, db.now_iso()),
        ).fetchone():
            return _render_users(
                request, user,
                error=f"Une invitation est déjà en attente pour {email}.",
            )
        token, invitation_id = _create_invitation(conn, email, user["u"], role)
        subject, body = mailer.invitation_message(
            _absolute_url(f"/register?token={token}"), INVITATION_TTL_HOURS
        )
        try:
            mailer.send(email, subject, body)
        except mailer.MailError as exc:
            # Aucun lien ne doit rester valide si le courriel n'est pas parti.
            conn.execute("UPDATE invitations SET revoked_at = ? WHERE id = ?",
                         (db.now_iso(), invitation_id))
            db.audit(conn, user["u"], "invitation_mail_failed",
                     f"email={email} {type(exc).__name__}")
            return _render_users(
                request, user,
                error=f"Envoi du courriel impossible ({type(exc).__name__}). "
                      "Invitation annulée, aucun lien n'est actif.",
            )
        db.audit(conn, user["u"], "invitation_sent",
                 f"email={email} role={role} id={invitation_id}")
    return _render_users(
        request, user,
        notice=f"Invitation envoyée à {email} — lien valable {INVITATION_TTL_HOURS} h.",
    )


@app.post("/admin/invitations/{invitation_id}/revoke", response_class=HTMLResponse)
def admin_revoke_invitation(request: Request, invitation_id: int, csrf: str = Form(...)):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_users(request, user, error="Jeton CSRF invalide.")
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM invitations WHERE id = ?", (invitation_id,)).fetchone()
        if not row:
            return _render_users(request, user, error="Invitation introuvable.")
        if row["used_at"]:
            return _render_users(request, user, error="Invitation déjà utilisée : rien à révoquer.")
        if row["revoked_at"]:
            return _render_users(request, user, error="Invitation déjà révoquée.")
        conn.execute("UPDATE invitations SET revoked_at = ? WHERE id = ?",
                     (db.now_iso(), invitation_id))
        db.audit(conn, user["u"], "invitation_revoked",
                 f"id={invitation_id} email={row['email']}")
    return _render_users(request, user, notice=f"Invitation pour {row['email']} révoquée.")


# ── Nœuds RPC : roue de secours (liste ordonnée, bascule automatique) ───────
def _render_nodes(request: Request, user: dict, *, probed: list | None = None,
                  **extra: object) -> HTMLResponse:
    rows = probed if probed is not None else nodes.summary()
    return templates.TemplateResponse(
        request, "nodes.html",
        _ctx(request, user, nodes=rows, active=nodes.cached_url(),
             rpc_url_env=os.environ.get("RPC_URL") or "",
             probe_timeout=nodes.PROBE_TIMEOUT, cache_ttl=nodes.CACHE_TTL,
             cooldown=nodes.FAILURE_COOLDOWN, genesis=nodes.GENESIS_G1, **extra),
    )


@app.get("/admin/nodes", response_class=HTMLResponse)
def admin_nodes(request: Request):
    """Liste ordonnée des nœuds RPC et nœud actuellement retenu."""
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    return _render_nodes(request, user)


@app.post("/admin/nodes", response_class=HTMLResponse)
def admin_node_add(request: Request, url: str = Form(""), csrf: str = Form(...)):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_nodes(request, user, error="Jeton CSRF invalide.")
    ok, message = nodes.add_node(url)
    if not ok:
        return _render_nodes(request, user, error=message)
    probed = nodes.status_all()          # sonde immédiate : l'admin voit l'état
    added = next((n for n in probed if n["url"] == url.strip()), None) or {}
    if added.get("last_error"):
        return _render_nodes(request, user, probed=probed,
                             error=f"{message} — mais la sonde échoue : {added['last_error']}")
    return _render_nodes(
        request, user, probed=probed,
        notice=(f"{message} — sonde OK ({added.get('latency_ms')} ms, "
                f"bloc {added.get('block')}, {added.get('symbol')})."))


@app.post("/admin/nodes/{node_id}/toggle", response_class=HTMLResponse)
def admin_node_toggle(request: Request, node_id: int, csrf: str = Form(...)):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_nodes(request, user, error="Jeton CSRF invalide.")
    ok, message = nodes.toggle_node(node_id)
    return _render_nodes(request, user, **({"notice" if ok else "error": message}))


@app.post("/admin/nodes/{node_id}/move", response_class=HTMLResponse)
def admin_node_move(request: Request, node_id: int, delta: int = Form(0),
                    csrf: str = Form(...)):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_nodes(request, user, error="Jeton CSRF invalide.")
    ok, message = nodes.move_node(node_id, 1 if delta >= 0 else -1)
    return _render_nodes(request, user, **({"notice" if ok else "error": message}))


@app.post("/admin/nodes/{node_id}/delete", response_class=HTMLResponse)
def admin_node_delete(request: Request, node_id: int, csrf: str = Form(...)):
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_nodes(request, user, error="Jeton CSRF invalide.")
    ok, message = nodes.delete_node(node_id)
    return _render_nodes(request, user, **({"notice" if ok else "error": message}))


@app.post("/admin/nodes/test", response_class=HTMLResponse)
def admin_nodes_test(request: Request, csrf: str = Form(...)):
    """Sonde TOUS les nœuds maintenant (le nœud actif peut changer)."""
    user, redirect = _admin_guard(request)
    if redirect:
        return redirect
    if not _csrf_ok(user, csrf):
        return _render_nodes(request, user, error="Jeton CSRF invalide.")
    probed = nodes.status_all()
    up = sum(1 for n in probed if not n.get("last_error"))
    return _render_nodes(
        request, user, probed=probed,
        notice=(f"Sonde terminée : {up}/{len(probed)} nœud(s) joignable(s) — "
                f"nœud actif : {nodes.cached_url() or 'aucun'}."))


@app.exception_handler(404)
async def not_found(request: Request, _exc) -> JSONResponse:
    return JSONResponse({"detail": "not found", "base_path": BASE_PATH or "/"}, status_code=404)


@app.post("/account/password", response_class=HTMLResponse)
def change_password(
    request: Request,
    current: str = Form(...),
    new: str = Form(...),
    csrf: str = Form(...),
):
    """Changement de mot de passe par l'utilisateur lui-même."""
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user["uid"],)).fetchone()
        wallet = conn.execute(
            "SELECT * FROM wallets WHERE user_id = ?", (user["uid"],)
        ).fetchone()
        if not _csrf_ok(user, csrf):
            return templates.TemplateResponse(
                request, "dashboard.html",
                _ctx(request, user, wallet=wallet, error="Jeton CSRF invalide."),
                status_code=403,
            )
        if not auth.verify_password(row["password_hash"], current):
            db.audit(conn, user["u"], "password_change_refused")
            return templates.TemplateResponse(
                request, "dashboard.html",
                _ctx(request, user, wallet=wallet, error="Mot de passe actuel incorrect."),
                status_code=401,
            )
        if len(new) < 10:
            return templates.TemplateResponse(
                request, "dashboard.html",
                _ctx(request, user, wallet=wallet, error="Le nouveau mot de passe doit faire 10 caractères minimum."),
                status_code=400,
            )
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (auth.hash_password(new), user["uid"]),
        )
        db.audit(conn, user["u"], "password_changed")
    return RedirectResponse(f"{BASE_PATH}/dashboard", status_code=303)


# ══════════════════════════════════════════════════════════════════════════
# Étape 3 — virements récurrents (mode dry-run par défaut)
# ══════════════════════════════════════════════════════════════════════════
import re
from datetime import date as _date
from decimal import Decimal, InvalidOperation

import scheduler as sched

ADDRESS_RE = re.compile(r"^g1[1-9A-HJ-NP-Za-km-z]{45,50}$")


def _parse_amount(raw: str) -> int:
    """« 12,50 » → 1250 centièmes."""
    try:
        value = Decimal(str(raw).replace(",", ".").strip()).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        raise ValueError("Montant invalide.")
    if value <= 0:
        raise ValueError("Le montant doit être strictement positif.")
    if value > Decimal("1000000"):
        raise ValueError("Montant déraisonnable (maximum 1 000 000).")
    return int(value * 100)


def _opt_int(raw: str | None) -> int | None:
    raw = (raw or "").strip()
    return int(raw) if raw else None


def _opt_str(raw: str | None) -> str | None:
    raw = (raw or "").strip()
    return raw or None


# ── Messages affichés : traduction des statuts en français lisible ─────────
# Purement présentationnel : aucune décision métier n'est prise ici. Chaque
# statut porte une forme au singulier et une au pluriel.
STATUS_LABELS: dict[str, tuple[str, str]] = {
    "ok":            ("exécuté", "exécutés"),
    "dry_run":       ("simulé", "simulés"),
    "insufficient":  ("refusé", "refusés (solde insuffisant)"),
    "below_deposit": ("refusé", "refusés (sous le dépôt existentiel)"),
    "error":         ("échec", "en échec"),
    "skipped":       ("ignoré", "ignorés (limite d'occurrences)"),
    "already_done":  ("déjà exécuté", "déjà exécutés"),
    "not_found":     ("introuvable", "introuvables"),
    "not_due":       ("aucune échéance aujourd'hui", "aucune échéance aujourd'hui"),
}
PERIODICITY_LABELS = {"monthly": "mensuel", "weekly": "hebdomadaire",
                      "daily": "tous les N jours"}


def _status_label(status: str, plural: bool = False) -> str:
    singular, plural_form = STATUS_LABELS.get(status, (status, status))
    return plural_form if plural else singular


def _human_result(result: dict) -> str:
    """Résultat d'une simulation/exécution en une phrase, sans dictionnaire brut."""
    status = str(result.get("status") or "?")
    detail = str(result.get("message") or "").strip()
    # « simulation : aucun ĞT transféré » est déjà porté par le libellé du statut.
    if status == "dry_run" and detail.lower().startswith("simulation"):
        detail = ""
    label = _status_label(status)
    if status == "dry_run":
        label += f", aucun {COIN} transféré"
    # Évite les redondances du type « déjà exécuté — déjà exécuté pour cette échéance ».
    if detail and (detail.lower() in label.lower() or label.lower() in detail.lower()):
        detail = ""
    return f"{label} — {detail}" if detail else label


def _human_counts(counts: object) -> str:
    """{'dry_run': 1, 'error': 2} → « 1 simulé, 2 en échec »."""
    if not isinstance(counts, dict) or not counts:
        return "aucune échéance traitée"
    parts: list[str] = []
    for status, number in counts.items():
        try:
            n = int(number)
        except (TypeError, ValueError):
            continue
        parts.append(f"{n} {_status_label(str(status), plural=n > 1)}")
    return ", ".join(parts) if parts else "aucune échéance traitée"


def _fr_date(value: object) -> str:
    """« 2026-12-09 » → « 09/12/2026 » (retourne l'entrée si illisible)."""
    try:
        return _date.fromisoformat(str(value)).strftime("%d/%m/%Y")
    except (TypeError, ValueError):
        return str(value)


def _render_transfers(request: Request, user: dict, **extra: object) -> HTMLResponse:
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT * FROM transfers WHERE user_id = ? ORDER BY id DESC", (user["uid"],)
        ).fetchall()
        items = []
        for t in rows:
            items.append({
                "t": t,
                "period": sched.describe(t),
                "next": sched.next_due(t, _date.today()),
                "amount": sched.format_amount(t["amount"], t["unit"]),
                "ok_count": conn.execute(
                    "SELECT COUNT(*) AS n FROM executions WHERE transfer_id = ? AND status = 'ok'",
                    (t["id"],)).fetchone()["n"],
                "history": conn.execute(
                    "SELECT * FROM executions WHERE transfer_id = ? ORDER BY id DESC LIMIT 4",
                    (t["id"],)).fetchall(),
            })
        recent = conn.execute(
            "SELECT e.*, t.recipient, t.label AS tlabel FROM executions e"
            " JOIN transfers t ON t.id = e.transfer_id"
            " WHERE t.user_id = ? ORDER BY e.id DESC LIMIT 20", (user["uid"],)
        ).fetchall()
    return templates.TemplateResponse(
        request, "transfers.html",
        _ctx(request, user, items=items, recent=recent, mode=sched.EXECUTION_MODE,
             sched_status=sched.scheduler_status(), today=_date.today(),
             fmt=sched.format_amount, **extra),
    )


def _owned(conn, user: dict, transfer_id: int):
    return conn.execute(
        "SELECT * FROM transfers WHERE id = ? AND user_id = ?", (transfer_id, user["uid"])
    ).fetchone()


def _validate_transfer_form(*, recipient: str, amount: str, unit: str, periodicity: str,
                            day_of_month: str, weekday: str, every_n_days: str,
                            start_date: str, end_date: str, max_occurrences: str,
                            label: str, keep_alive: str) -> tuple[dict | None, str | None]:
    """Règles de validation communes à la CRÉATION et à l'ÉDITION d'un virement.

    Retourne `(valeurs, None)` si le formulaire est valide, sinon `(None, message)`.
    Centraliser ces règles garantit qu'une édition ne peut pas contourner les
    contrôles appliqués à la création.
    """
    try:
        cents = _parse_amount(amount)
    except ValueError as exc:
        return None, str(exc)

    recipient = recipient.strip()
    if not ADDRESS_RE.match(recipient):
        return None, ("Adresse Ğ1 invalide : elle doit commencer par « g1 » "
                      "et faire ~47 caractères.")
    if periodicity not in ("monthly", "weekly", "daily"):
        return None, "Périodicité inconnue."
    unit = unit if unit in ("g1", "ud") else "g1"

    try:
        dom, wd, n = _opt_int(day_of_month), _opt_int(weekday), _opt_int(every_n_days)
        max_occ = _opt_int(max_occurrences)
        start = (start_date or "").strip() or _date.today().isoformat()
        _date.fromisoformat(start)
        end = (end_date or "").strip() or None
        if end:
            _date.fromisoformat(end)
            if end < start:
                raise ValueError
    except ValueError:
        return None, "Date ou nombre invalide (format AAAA-MM-JJ)."

    if periodicity == "monthly":
        dom, wd, n = min(max(dom or 1, 1), 28), None, None
    elif periodicity == "weekly":
        dom, wd, n = None, (wd or 0) % 7, None
    else:
        dom, wd, n = None, None, max(n or 1, 1)

    return {
        "recipient": recipient,
        "label": _opt_str(label),
        "amount": cents,
        "unit": unit,
        "periodicity": periodicity,
        "day_of_month": dom,
        "weekday": wd,
        "every_n_days": n,
        "start_date": start,
        "end_date": end,
        "max_occurrences": max_occ,
        "keep_alive": 1 if keep_alive else 0,
    }, None


def _row_to_form(row) -> dict:
    """Ligne `transfers` → valeurs du formulaire d'édition (montant décimal).

    Le montant est stocké en centièmes quelle que soit l'unité (`g1` ou `ud`) :
    la conversion inverse de `_parse_amount` est donc la même dans les deux cas.
    """
    amount = row["amount"]
    return {
        "recipient": row["recipient"],
        "amount": "" if amount is None else f"{int(amount) / 100:.2f}".replace(".", ","),
        "unit": row["unit"] or "g1",
        "periodicity": row["periodicity"],
        "day_of_month": row["day_of_month"],
        "weekday": row["weekday"],
        "every_n_days": row["every_n_days"],
        "start_date": row["start_date"],
        "end_date": row["end_date"] or "",
        "max_occurrences": row["max_occurrences"],
        "label": row["label"] or "",
        "keep_alive": bool(row["keep_alive"]),
    }


def _render_transfer_edit(request: Request, user: dict, row, values: dict,
                          error: str | None = None) -> HTMLResponse:
    return templates.TemplateResponse(
        request, "transfer_edit.html",
        _ctx(request, user, t=row, v=values, error=error),
    )


@app.get("/transfers", response_class=HTMLResponse)
def transfers_page(request: Request):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    # Messages portés par la redirection POST→GET (création, édition) : le
    # motif « redirect after post » évite qu'un rechargement de page rejoue
    # l'écriture du formulaire.
    extra: dict[str, str] = {}
    for key in ("notice", "error"):
        value = (request.query_params.get(key) or "").strip()
        if value:
            extra[key] = value
    return _render_transfers(request, user, **extra)


@app.post("/transfers", response_class=HTMLResponse)
def transfer_create(
    request: Request,
    recipient: str = Form(...),
    amount: str = Form(...),
    unit: str = Form("g1"),
    periodicity: str = Form("monthly"),
    day_of_month: str = Form(""),
    weekday: str = Form(""),
    every_n_days: str = Form(""),
    start_date: str = Form(""),
    end_date: str = Form(""),
    max_occurrences: str = Form(""),
    label: str = Form(""),
    keep_alive: str = Form(""),
    csrf: str = Form(...),
):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")

    values, error = _validate_transfer_form(
        recipient=recipient, amount=amount, unit=unit, periodicity=periodicity,
        day_of_month=day_of_month, weekday=weekday, every_n_days=every_n_days,
        start_date=start_date, end_date=end_date, max_occurrences=max_occurrences,
        label=label, keep_alive=keep_alive,
    )
    if error:
        return _render_transfers(request, user, error=error)

    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO transfers (user_id, recipient, label, amount, unit, periodicity,"
            " day_of_month, weekday, every_n_days, start_date, end_date, max_occurrences,"
            " keep_alive, is_active, created_at, created_by)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)",
            (user["uid"], values["recipient"], values["label"], values["amount"],
             values["unit"], values["periodicity"], values["day_of_month"],
             values["weekday"], values["every_n_days"], values["start_date"],
             values["end_date"], values["max_occurrences"], values["keep_alive"],
             db.now_iso(), user["u"]),
        )
        db.audit(conn, user["u"], "transfer_created",
                 f"id={cur.lastrowid} recipient={values['recipient']}"
                 f" amount={values['amount']}{values['unit']} {values['periodicity']}")
    return _render_transfers(
        request, user,
        notice=(f"Virement récurrent créé : "
                f"{sched.format_amount(values['amount'], values['unit'])} — "
                f"{PERIODICITY_LABELS.get(values['periodicity'], values['periodicity'])}."),
    )


@app.get("/transfers/{transfer_id}/edit", response_class=HTMLResponse)
def transfer_edit_page(request: Request, transfer_id: int):
    """Formulaire pré-rempli d'édition d'un virement programmé existant."""
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    with db.connect() as conn:
        row = _owned(conn, user, transfer_id)
    if not row:
        # Virement inexistant OU appartenant à un autre utilisateur : le même
        # message dans les deux cas, pour ne pas révéler l'existence d'un id.
        return _render_transfers(request, user, error="Virement introuvable.")
    return _render_transfer_edit(request, user, row, _row_to_form(row))


@app.post("/transfers/{transfer_id}/edit", response_class=HTMLResponse)
def transfer_update(
    request: Request,
    transfer_id: int,
    recipient: str = Form(...),
    amount: str = Form(...),
    unit: str = Form("g1"),
    periodicity: str = Form("monthly"),
    day_of_month: str = Form(""),
    weekday: str = Form(""),
    every_n_days: str = Form(""),
    start_date: str = Form(""),
    end_date: str = Form(""),
    max_occurrences: str = Form(""),
    label: str = Form(""),
    keep_alive: str = Form(""),
    csrf: str = Form(...),
):
    """Met à jour un virement existant SANS toucher à son historique.

    `is_active`, `created_at`, `created_by` et la table `executions` sont
    volontairement préservés : modifier un virement ne doit ni le réactiver, ni
    effacer la trace des exécutions déjà passées.
    """
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)

    # Valeurs brutes du formulaire : réaffichées telles quelles en cas de refus.
    raw = {
        "recipient": recipient, "amount": amount, "unit": unit,
        "periodicity": periodicity, "day_of_month": day_of_month,
        "weekday": weekday, "every_n_days": every_n_days,
        "start_date": start_date, "end_date": end_date,
        "max_occurrences": max_occurrences, "label": label,
        "keep_alive": bool(keep_alive),
    }

    with db.connect() as conn:
        row = _owned(conn, user, transfer_id)
        if not row:
            return _render_transfers(request, user, error="Virement introuvable.")
        if not _csrf_ok(user, csrf):
            return _render_transfer_edit(request, user, row, raw,
                                         error="Jeton CSRF invalide.")
        values, error = _validate_transfer_form(
            recipient=recipient, amount=amount, unit=unit, periodicity=periodicity,
            day_of_month=day_of_month, weekday=weekday, every_n_days=every_n_days,
            start_date=start_date, end_date=end_date, max_occurrences=max_occurrences,
            label=label, keep_alive=keep_alive,
        )
        if error:
            return _render_transfer_edit(request, user, row, raw, error=error)
        conn.execute(
            "UPDATE transfers SET recipient = ?, label = ?, amount = ?, unit = ?,"
            " periodicity = ?, day_of_month = ?, weekday = ?, every_n_days = ?,"
            " start_date = ?, end_date = ?, max_occurrences = ?, keep_alive = ?"
            " WHERE id = ? AND user_id = ?",
            (values["recipient"], values["label"], values["amount"], values["unit"],
             values["periodicity"], values["day_of_month"], values["weekday"],
             values["every_n_days"], values["start_date"], values["end_date"],
             values["max_occurrences"], values["keep_alive"], transfer_id, user["uid"]),
        )
        db.audit(conn, user["u"], "transfer_updated",
                 f"id={transfer_id} recipient={values['recipient']}"
                 f" amount={values['amount']}{values['unit']} {values['periodicity']}")
    notice = (f"Virement #{transfer_id} modifié : "
              f"{sched.format_amount(values['amount'], values['unit'])} — "
              f"{PERIODICITY_LABELS.get(values['periodicity'], values['periodicity'])}.")
    return RedirectResponse(
        f"{BASE_PATH}/transfers?notice={quote(notice)}", status_code=303)


@app.post("/transfers/{transfer_id}/toggle", response_class=HTMLResponse)
def transfer_toggle(request: Request, transfer_id: int, csrf: str = Form(...)):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")
    with db.connect() as conn:
        row = _owned(conn, user, transfer_id)
        if not row:
            return _render_transfers(request, user, error="Virement introuvable.")
        new_state = 0 if row["is_active"] else 1
        conn.execute("UPDATE transfers SET is_active = ? WHERE id = ?", (new_state, transfer_id))
        db.audit(conn, user["u"], "transfer_toggled", f"id={transfer_id} active={new_state}")
    return _render_transfers(
        request, user,
        notice=f"Virement #{transfer_id} {'activé' if new_state else 'suspendu'}.")


@app.post("/transfers/{transfer_id}/delete", response_class=HTMLResponse)
def transfer_delete(request: Request, transfer_id: int, csrf: str = Form(...)):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")
    with db.connect() as conn:
        row = _owned(conn, user, transfer_id)
        if not row:
            return _render_transfers(request, user, error="Virement introuvable.")
        conn.execute("DELETE FROM transfers WHERE id = ? AND user_id = ?",
                     (transfer_id, user["uid"]))
        db.audit(conn, user["u"], "transfer_deleted",
                 f"id={transfer_id} recipient={row['recipient']}")
    return _render_transfers(
        request, user,
        notice=f"Virement #{transfer_id} supprimé (historique associé effacé).")


@app.post("/transfers/{transfer_id}/simulate", response_class=HTMLResponse)
def transfer_simulate(request: Request, transfer_id: int, csrf: str = Form(...)):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")
    with db.connect() as conn:
        if not _owned(conn, user, transfer_id):
            return _render_transfers(request, user, error="Virement introuvable.")
    result = sched.run_single(transfer_id, dry_run=True, force=True, trigger="manual")
    return _render_transfers(
        request, user,
        notice=f"Virement #{transfer_id} : {_human_result(result)}.")


@app.post("/transfers/{transfer_id}/execute", response_class=HTMLResponse)
def transfer_execute(request: Request, transfer_id: int, csrf: str = Form(...)):
    """Exécution RÉELLE d'un virement — refusée hors mode `live`.

    Distinct de `/simulate` (toujours `dry_run=True`) : ici la transaction est
    réellement signée et soumise à la blockchain. Le garde-fou est côté serveur :
    même si le bouton n'est pas rendu en mode simulé, la route refuse d'exécuter.
    """
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")
    if sched.EXECUTION_MODE != "live":
        return _render_transfers(
            request, user,
            error=("Exécution réelle refusée : le service est en mode simulé "
                   f"(EXECUTION_MODE={sched.EXECUTION_MODE})."))
    with db.connect() as conn:
        if not _owned(conn, user, transfer_id):
            return _render_transfers(request, user, error="Virement introuvable.")
    result = sched.run_single(transfer_id, dry_run=False, force=True, trigger="manual")
    return _render_transfers(
        request, user,
        notice=f"Virement #{transfer_id} : {_human_result(result)}.")


@app.post("/transfers/run", response_class=HTMLResponse)
def transfers_run(request: Request, csrf: str = Form(...)):
    user = _current_user(request)
    if not user:
        return RedirectResponse(f"{BASE_PATH}/login", status_code=303)
    if not _csrf_ok(user, csrf):
        return _render_transfers(request, user, error="Jeton CSRF invalide.")
    result = sched.run_due_transfers(dry_run=True, trigger="manual")
    due = int(result.get("due") or 0)
    mode_label = "simulation" if result.get("mode") == "dry_run" else "exécution réelle"
    if due == 0:
        notice = (f"Échéances du {_fr_date(result.get('date'))} : aucun virement à traiter "
                  f"({mode_label}).")
    else:
        notice = (f"Échéances du {_fr_date(result.get('date'))} : {due} virement(s) traité(s) "
                  f"en {mode_label} — {_human_counts(result.get('counts'))}.")
    return _render_transfers(request, user, notice=notice)


# ══════════════════════════════════════════════════════════════════════════
# Étape 5 — API consolidée pour Home Assistant (jeton partagé)
# ══════════════════════════════════════════════════════════════════════════
HA_API_TOKEN = os.environ.get("HA_API_TOKEN", "")


def _ha_authorized(request: Request) -> bool:
    if not HA_API_TOKEN:
        # Service non exposé (127.0.0.1) : seul l'hôte peut l'atteindre.
        return True
    provided = request.headers.get("x-auth-token") or request.query_params.get("token", "")
    return hmac.compare_digest(HA_API_TOKEN, provided)


@app.get("/api/ha/state")
def ha_state(request: Request):
    """État consolidé destiné aux capteurs `rest` de Home Assistant."""
    if not _ha_authorized(request):
        return JSONResponse({"detail": "jeton invalide"}, status_code=401)

    today = _date.today()
    with db.connect() as conn:
        wallets = conn.execute("SELECT address, label FROM wallets").fetchall()
        active = conn.execute("SELECT * FROM transfers WHERE is_active = 1").fetchall()
        transfers_total = conn.execute("SELECT COUNT(*) AS n FROM transfers").fetchone()["n"]
        last = conn.execute("SELECT * FROM executions ORDER BY id DESC LIMIT 1").fetchone()
        alerts = conn.execute(
            "SELECT status, message FROM executions"
            " WHERE status IN ('insufficient','below_deposit','error')"
            " AND due_date >= date('now','-7 day') ORDER BY id DESC LIMIT 5"
        ).fetchall()

    total = transferable = 0
    reachable = True
    for w in wallets:
        try:
            info = _cached_balance(w["address"])
            total += int(info.get("total_balance", 0))
            transferable += int(info.get("transferable_balance", 0))
        except (G1CliError, AttributeError, TypeError, ValueError):
            reachable = False

    upcoming = []
    for t in active:
        due = sched.next_due(t, today)
        if due:
            upcoming.append((due, t))
    upcoming.sort(key=lambda item: item[0])
    nxt = upcoming[0] if upcoming else None
    status = sched.scheduler_status()

    return {
        "service": SERVICE_NAME,
        "version": APP_VERSION,
        "network": g1cli.network,
        "execution_mode": sched.EXECUTION_MODE,
        "scheduler_running": bool(status.get("running")),
        "scheduler_next_run": (status.get("jobs") or [{}])[0].get("next_run") or "",
        "node_reachable": reachable,
        "wallets": len(wallets),
        "balance_total": total,
        "balance_transferable": transferable,
        "transfers_active": len(active),
        "transfers_total": transfers_total,
        "next_due_date": nxt[0].isoformat() if nxt else "",
        "next_due_days": (nxt[0] - today).days if nxt else None,
        "next_due_amount": int(nxt[1]["amount"]) if nxt else 0,
        "next_due_unit": nxt[1]["unit"] if nxt else "",
        "last_execution_status": last["status"] if last else "",
        "last_execution_at": last["executed_at"] if last else "",
        "last_execution_message": (last["message"] or "") if last else "",
        "last_execution_amount": int(last["amount"]) if last and last["amount"] else 0,
        "alerts": len(alerts),
        "alert_messages": [f"{r['status']} : {r['message']}" for r in alerts],
        "checked_at": db.now_iso(),
    }
