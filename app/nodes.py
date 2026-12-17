"""Roue de secours des nœuds RPC Ğ1 (Duniter v2s).

POURQUOI CE MODULE
------------------
`g1cli 1.0.0-RC2` embarque une liste d'endpoints publics, mais **sans repli**.
Vérifié le 17/12/2026 :

    $ g1cli -n g1 -a <adresse> account balance
    {"error_type":"Duniter","error":"can not connect to duniter wss://g1.axiom-team.fr/ws"}

alors que **neuf autres nœuds publics répondaient** au même moment. Un virement
— et le pré-contrôle du DU, qui lit la chaîne — échouait donc pour la simple
indisponibilité d'un nœud. Ce module fournit la roue de secours.

CE QU'IL FAIT
-------------
1. Il maintient une liste **ordonnée** de nœuds `wss://`, persistée en base
   (table `rpc_nodes`) et amorcée depuis la variable `RPC_NODES` au premier
   démarrage. La liste est modifiable depuis l'interface d'administration.
2. Avant un appel, il retient le **premier nœud qui répond** à une sonde courte
   (handshake WebSocket + `system_properties` + genesis), résultat mis en cache
   `RPC_NODE_TTL` secondes (60 par défaut) — sonder à chaque appel coûterait
   plusieurs secondes par opération.
3. En cas d'échec **réseau** d'une opération, `FailoverG1Cli` bascule aussitôt
   sur le nœud suivant, sans attendre l'expiration du cache ; le nœud fautif est
   mis en quarantaine `FAILURE_COOLDOWN` secondes (30 par défaut) pour ne pas
   re-sonder un nœud mort à chaque appel.
4. Un nœud dont le **genesis** diffère de celui de Ğ1 est refusé : on ne signe
   pas une transaction sur la mauvaise chaîne (protection contre un nœud ĞTest
   ou un fork).

TRANSMISSION DE L'URL À Ğ1CLI
-----------------------------
Tous les appels passent `-u <url>` (jamais `-n` seul) :

- `-n g1` seul est **inutilisable** : il tape le premier endpoint intégré, sans
  repli (constaté ci-dessus) ;
- `-u <url>` seul fonctionne sur RC2 (balance, indexer vérifiés) **et** reste
  compatible avec le build ĞTest `0.6.1`, où `-n` et `-u` étaient déclarés
  mutuellement exclusifs ;
- les nœuds Ğ1 publics étant en `wss://`, le refus `InsecureUrl` de `subxt`
  (qui ne vise que `ws://` non-loopback) ne s'applique pas : aucun pont n'est
  nécessaire sur mainnet.
"""
from __future__ import annotations

import json
import os
import time
from typing import Any, Iterable, Sequence

import db

# ── Genesis Ğ1 mainnet ──────────────────────────────────────────────────────
# Relevé le 17/12/2026 sur les 9 nœuds publics joignables : identique partout.
GENESIS_G1 = "0xfeb770bbb0344dabc8366b0d1f889a8e4e6ca09b914006655fe795920deb6d56"

# ── Réglages (surchargeables par l'environnement) ───────────────────────────
PROBE_TIMEOUT = float(os.environ.get("RPC_PROBE_TIMEOUT", "3"))
CACHE_TTL = float(os.environ.get("RPC_NODE_TTL", "60"))
FAILURE_COOLDOWN = float(os.environ.get("RPC_FAILURE_COOLDOWN", "30"))
# Le genesis attendu n'est vérifié que sur mainnet : ĞTest a le sien.
CHECK_GENESIS = os.environ.get("G1_NETWORK", "gtest").strip().lower() in ("g1", "mainnet")

# ── Fragments d'erreur caractérisant un problème RÉSEAU (donc « on bascule ») ─
# Tout le reste (erreur du runtime, solde insuffisant, dépôt existentiel…) est
# une décision métier : rejouer sur un autre nœud donnerait le même résultat.
TRANSPORT_HINTS: tuple[str, ...] = (
    "can not connect", "cannot connect", "connection", "connect",
    "timeout", "timed out", "network", "unreachable", "broken pipe",
    "reset by peer", "dns", "io error", "os error", "transport",
    "websocket", "handshake", "closed", "refused", "insecureurl",
    "no route", "unexpected eof",
    # Fragments propres à substrate-interface / websocket-client (envoi natif).
    "ssl", "tls", "certificate", "name or service not known",
    "temporary failure", "bad handshake", "connect call failed",
)

# ── État mémoire (par processus) ────────────────────────────────────────────
_cache: dict[str, Any] = {"url": None, "at": 0.0}
_failures: dict[str, float] = {}


# ══════════════════════════════════════════════════════════════════════════
# Liste des nœuds (persistée en base)
# ══════════════════════════════════════════════════════════════════════════
def validate_url(url: str) -> tuple[bool, str | None]:
    """Contrôle de forme d'une URL de nœud (avant enregistrement)."""
    url = (url or "").strip()
    if not url:
        return False, "URL vide."
    if not url.startswith(("wss://", "ws://")):
        return False, "L'URL doit commencer par « wss:// » (ou « ws:// » sur la loopback)."
    if url.startswith("ws://") and not any(
        host in url for host in ("ws://127.0.0.1", "ws://localhost", "ws://[::1]")
    ):
        return False, ("« ws:// » non-loopback est refusé par Ğ1cli (subxt/InsecureUrl) : "
                       "utilisez « wss:// ».")
    if len(url) > 200:
        return False, "URL trop longue (200 caractères maximum)."
    return True, None


def _env_nodes() -> list[str]:
    """Liste de `RPC_NODES` (séparée par des virgules), nettoyée et dédoublonnée."""
    raw = os.environ.get("RPC_NODES", "") or ""
    seen: list[str] = []
    for part in raw.split(","):
        url = part.strip()
        if url and url not in seen and validate_url(url)[0]:
            seen.append(url)
    return seen


def seed_from_env(conn=None) -> list[str]:
    """Amorce la table depuis `RPC_NODES` si elle est vide. Idempotent.

    Ne fait rien si la table contient déjà des lignes : une liste ajustée depuis
    l'interface web ne doit pas être écrasée par le contenu de `.env`.
    """
    urls = _env_nodes()
    if not urls:
        return []
    own = conn is None
    conn = conn or db.connect()
    try:
        if conn.execute("SELECT COUNT(*) AS n FROM rpc_nodes").fetchone()["n"]:
            return []
        for position, url in enumerate(urls):
            conn.execute(
                "INSERT OR IGNORE INTO rpc_nodes (url, position, is_enabled, created_at)"
                " VALUES (?, ?, 1, ?)",
                (url, position, db.now_iso()),
            )
        conn.commit()
        print(f"[nodes] liste amorcée depuis RPC_NODES : {len(urls)} nœud(s)", flush=True)
        return urls
    finally:
        if own:
            conn.close()


def list_nodes(*, enabled_only: bool = False, conn=None) -> list[Any]:
    """Nœuds ordonnés. Retourne [] si la table n'existe pas encore."""
    own = conn is None
    try:
        conn = conn or db.connect()
    except Exception:  # pragma: no cover — base inaccessible
        return []
    try:
        sql = "SELECT * FROM rpc_nodes"
        if enabled_only:
            sql += " WHERE is_enabled = 1"
        sql += " ORDER BY position, id"
        return conn.execute(sql).fetchall()
    except Exception:
        # Table absente (avant `init_db()`) : liste vide plutôt qu'exception.
        return []
    finally:
        if own:
            try:
                conn.close()
            except Exception:
                pass


def urls(*, enabled_only: bool = True) -> list[str]:
    return [row["url"] for row in list_nodes(enabled_only=enabled_only)]


def add_node(url: str, conn=None) -> tuple[bool, str]:
    """Ajoute un nœud en fin de liste. Retourne (ok, message)."""
    ok, error = validate_url(url)
    if not ok:
        return False, error or "URL invalide."
    url = url.strip()
    own = conn is None
    conn = conn or db.connect()
    try:
        if conn.execute("SELECT 1 FROM rpc_nodes WHERE url = ?", (url,)).fetchone():
            return False, "Ce nœud figure déjà dans la liste."
        position = conn.execute(
            "SELECT COALESCE(MAX(position), -1) + 1 AS p FROM rpc_nodes"
        ).fetchone()["p"]
        conn.execute(
            "INSERT INTO rpc_nodes (url, position, is_enabled, created_at)"
            " VALUES (?, ?, 1, ?)",
            (url, int(position), db.now_iso()),
        )
        db.audit(conn, "admin", "rpc_node_added", url)
        conn.commit()
        return True, f"Nœud ajouté : {url}"
    finally:
        if own:
            conn.close()


def delete_node(node_id: int, conn=None) -> tuple[bool, str]:
    own = conn is None
    conn = conn or db.connect()
    try:
        row = conn.execute("SELECT url FROM rpc_nodes WHERE id = ?", (node_id,)).fetchone()
        if not row:
            return False, "Nœud introuvable."
        conn.execute("DELETE FROM rpc_nodes WHERE id = ?", (node_id,))
        db.audit(conn, "admin", "rpc_node_deleted", row["url"])
        conn.commit()
        if _cache.get("url") == row["url"]:
            invalidate()
        return True, f"Nœud retiré : {row['url']}"
    finally:
        if own:
            conn.close()


def toggle_node(node_id: int, conn=None) -> tuple[bool, str]:
    own = conn is None
    conn = conn or db.connect()
    try:
        row = conn.execute(
            "SELECT url, is_enabled FROM rpc_nodes WHERE id = ?", (node_id,)
        ).fetchone()
        if not row:
            return False, "Nœud introuvable."
        new_state = 0 if row["is_enabled"] else 1
        conn.execute("UPDATE rpc_nodes SET is_enabled = ? WHERE id = ?", (new_state, node_id))
        db.audit(conn, "admin", "rpc_node_toggled", f"{row['url']} enabled={new_state}")
        conn.commit()
        invalidate()
        return True, f"{row['url']} {'activé' if new_state else 'désactivé'}."
    finally:
        if own:
            conn.close()


def move_node(node_id: int, delta: int, conn=None) -> tuple[bool, str]:
    """Remonte (`delta=-1`) ou descend (`delta=+1`) un nœud dans l'ordre."""
    own = conn is None
    conn = conn or db.connect()
    try:
        rows = conn.execute("SELECT id, url FROM rpc_nodes ORDER BY position, id").fetchall()
        ids = [r["id"] for r in rows]
        if node_id not in ids:
            return False, "Nœud introuvable."
        index = ids.index(node_id)
        target = index + (1 if delta > 0 else -1)
        if not 0 <= target < len(ids):
            return False, "Le nœud est déjà en bout de liste."
        ids[index], ids[target] = ids[target], ids[index]
        for position, ident in enumerate(ids):
            conn.execute("UPDATE rpc_nodes SET position = ? WHERE id = ?", (position, ident))
        db.audit(conn, "admin", "rpc_node_moved", f"id={node_id} delta={delta}")
        conn.commit()
        invalidate()
        return True, "Ordre mis à jour."
    finally:
        if own:
            conn.close()


# ══════════════════════════════════════════════════════════════════════════
# Sonde de joignabilité
# ══════════════════════════════════════════════════════════════════════════
def _rpc(ws, request_id: int, method: str, timeout: float, params: Sequence | None = None) -> Any:
    ws.send(json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method,
                        "params": list(params or [])}))
    return json.loads(ws.recv(timeout=timeout)).get("result")


def probe(url: str, timeout: float | None = None) -> dict[str, Any]:
    """Sonde un nœud : handshake + réseau + genesis. Ne lève jamais."""
    timeout = float(timeout or PROBE_TIMEOUT)
    started = time.time()
    result: dict[str, Any] = {
        "url": url, "ok": False, "latency_ms": None, "chain": None,
        "symbol": None, "block": None, "genesis": None, "error": None,
    }
    try:
        # Fourni par `uvicorn[standard]` (dépendance explicite dans requirements).
        from websockets.sync.client import connect
    except ImportError:  # pragma: no cover
        result["error"] = "module « websockets » indisponible"
        return result
    try:
        with connect(url, open_timeout=timeout, close_timeout=min(timeout, 2.0)) as ws:
            props = _rpc(ws, 1, "system_properties", timeout) or {}
            chain = _rpc(ws, 2, "system_chain", timeout)
            genesis = _rpc(ws, 3, "chain_getBlockHash", timeout, [0])
            header = _rpc(ws, 4, "chain_getHeader", timeout)
        result["latency_ms"] = int((time.time() - started) * 1000)
        result["chain"] = chain
        result["symbol"] = props.get("tokenSymbol")
        result["genesis"] = genesis
        if header and header.get("number"):
            result["block"] = int(header["number"], 16)
        if CHECK_GENESIS and genesis and genesis != GENESIS_G1:
            result["error"] = "genesis différent de celui de Ğ1 mainnet (mauvais réseau ?)"
            return result
        result["ok"] = True
    except Exception as exc:  # réseau, TLS, timeout, RPC : on ne bascule que sur un échec
        result["error"] = f"{type(exc).__name__} : {exc}"[:200]
    return result


def _record_probe(node_id: int | None, result: dict[str, Any]) -> None:
    """Mémorise le résultat de sonde (latence, dernière erreur) pour l'UI."""
    if node_id is None:
        return
    try:
        with db.connect() as conn:
            if result["ok"]:
                conn.execute(
                    "UPDATE rpc_nodes SET last_ok_at = ?, latency_ms = ?, last_error = NULL"
                    " WHERE id = ?",
                    (db.now_iso(), result["latency_ms"], node_id),
                )
            else:
                conn.execute(
                    "UPDATE rpc_nodes SET latency_ms = NULL, last_error = ? WHERE id = ?",
                    ((result["error"] or "injoignable")[:200], node_id),
                )
    except Exception:
        pass


def probe_all(*, enabled_only: bool = True) -> list[dict[str, Any]]:
    """Sonde tous les nœuds (bouton « tester » de l'interface)."""
    results: list[dict[str, Any]] = []
    for row in list_nodes(enabled_only=enabled_only):
        result = probe(row["url"])
        _record_probe(row["id"], result)
        results.append(result)
    return results


# ══════════════════════════════════════════════════════════════════════════
# Nœud actif : cache, quarantaine, bascule
# ══════════════════════════════════════════════════════════════════════════
def invalidate(url: str | None = None) -> None:
    """Oublie le nœud actif (et le met en quarantaine si `url` est fourni)."""
    if url:
        _failures[url] = time.time()
    _cache["url"] = None
    _cache["at"] = 0.0


def cached_url() -> str | None:
    """Dernier nœud retenu, SANS sonder (affichage seulement)."""
    url = _cache.get("url")
    if url and time.time() - float(_cache.get("at") or 0) < CACHE_TTL:
        return url
    return None


def _quarantined(url: str) -> bool:
    at = _failures.get(url)
    if at is None:
        return False
    if time.time() - at > FAILURE_COOLDOWN:
        _failures.pop(url, None)
        return False
    return True


def active_url(*, force: bool = False, exclude: Iterable[str] = ()) -> str | None:
    """Premier nœud joignable, dans l'ordre de la liste (cache `CACHE_TTL`).

    Retourne `None` si aucun nœud n'est joignable — l'appelant décide alors du
    repli (endpoints intégrés du binaire, ou pont RPC local en ĞTest).
    """
    excluded = {u for u in exclude}
    if not force and not excluded:
        hit = cached_url()
        if hit:
            return hit
    rows = [r for r in list_nodes(enabled_only=True) if r["url"] not in excluded]
    if not rows:
        return None
    # Les nœuds récemment en échec passent en dernier (mais restent essayés si
    # tous les autres sont en quarantaine : mieux vaut un dernier recours).
    ordered = ([r for r in rows if not _quarantined(r["url"])]
               + [r for r in rows if _quarantined(r["url"])])
    for row in ordered:
        result = probe(row["url"])
        _record_probe(row["id"], result)
        if result["ok"]:
            _cache["url"] = row["url"]
            _cache["at"] = time.time()
            _failures.pop(row["url"], None)
            return row["url"]
    _cache["url"] = None
    _cache["at"] = time.time()
    return None


def rpc_url() -> str | None:
    """URL à transmettre à Ğ1cli / `ud_value` pour l'opération en cours.

    Ordre de priorité : nœud actif de la liste gérée, puis `RPC_URL` (pont RPC
    local en ĞTest), puis `None` (endpoints intégrés du binaire).
    """
    url = active_url()
    if url:
        return url
    return os.environ.get("RPC_URL") or None


def failover_urls() -> list[str | None]:
    """Nœuds à essayer successivement, nœud actif en tête.

    Liste gérée vide ⇒ un seul essai avec `RPC_URL` (ou `None`).
    """
    rows = urls(enabled_only=True)
    if not rows:
        return [os.environ.get("RPC_URL") or None]
    head = cached_url() or active_url()
    if head and head in rows:
        rows.remove(head)
        rows.insert(0, head)
    return list(rows)


def is_transport_error(exc: BaseException) -> bool:
    """True si l'erreur justifie d'essayer un AUTRE nœud.

    Le marqueur `transport` est posé par `substrate.NativeTransportError` : sans
    lui, la bascule dépendrait du seul libellé du message.
    """
    if getattr(exc, "transport", False):
        return True
    message = str(exc).lower()
    return any(hint in message for hint in TRANSPORT_HINTS)


def with_failover(operation, *, error_class: type[BaseException] = RuntimeError):
    """Exécute `operation(url)` sur chaque nœud jusqu'à un succès.

    Une erreur **réseau** fait essayer le nœud suivant (le fautif passe en
    quarantaine `FAILURE_COOLDOWN` secondes) ; une erreur **métier** est
    propagée aussitôt, car un autre nœud rendrait le même verdict. Le nœud qui a
    réellement servi est mémorisé, pour que l'affichage suive les bascules.

    `FailoverG1Cli` reste le chemin de Ğ1cli (sous-processus) ; ce helper sert à
    l'envoi **natif** (`app/substrate.py`), qui a besoin d'une URL et non d'un
    binaire. `operation` reçoit l'URL retenue (`None` si aucune liste n'est
    définie : à l'appelant de refuser ce cas).
    """
    last: BaseException | None = None
    tried: set = set()
    for url in failover_urls():
        if url in tried:
            continue
        tried.add(url)
        try:
            result = operation(url)
        except Exception as exc:  # noqa: BLE001 — classé immédiatement après
            if not is_transport_error(exc):
                raise
            last = exc
            invalidate(url)
            print(f"[nodes] nœud injoignable ({url or 'endpoints intégrés'}) : "
                  f"{exc} — bascule sur le suivant", flush=True)
            continue
        if url:
            _cache["url"] = url
            _cache["at"] = time.time()
            _failures.pop(url, None)
        return result
    if last is not None:
        raise last
    raise error_class("aucun nœud RPC disponible")


def summary() -> list[dict[str, Any]]:
    """État de la liste pour l'interface (aucune sonde : instantané)."""
    active = cached_url()
    out: list[dict[str, Any]] = []
    for row in list_nodes(enabled_only=False):
        out.append({
            "id": row["id"], "url": row["url"], "position": row["position"],
            "is_enabled": bool(row["is_enabled"]),
            "latency_ms": row["latency_ms"], "last_ok_at": row["last_ok_at"],
            "last_error": row["last_error"], "is_active": row["url"] == active,
            "quarantined": _quarantined(row["url"]),
        })
    return out


def status_all() -> list[dict[str, Any]]:
    """Sonde tous les nœuds et retourne leur état (bouton « tester »)."""
    active = active_url(force=True)
    results = {r["url"]: r for r in probe_all()}
    out: list[dict[str, Any]] = []
    for row in list_nodes(enabled_only=False):
        result = results.get(row["url"], {})
        out.append({
            "id": row["id"], "url": row["url"], "position": row["position"],
            "is_enabled": bool(row["is_enabled"]),
            "latency_ms": result.get("latency_ms"),
            "chain": result.get("chain"), "symbol": result.get("symbol"),
            "block": result.get("block"),
            "last_ok_at": db.now_iso() if result.get("ok") else row["last_ok_at"],
            "last_error": result.get("error") or row["last_error"],
            "is_active": row["url"] == active,
            "quarantined": _quarantined(row["url"]),
        })
    return out


# ══════════════════════════════════════════════════════════════════════════
# Client Ğ1cli avec bascule automatique
# ══════════════════════════════════════════════════════════════════════════
class FailoverG1Cli:
    """Façade sur `G1Cli` : résout le nœud à chaque appel et bascule sur échec.

    Toute méthode de `G1Cli` est disponible (délégation par `__getattr__`). Une
    erreur **réseau** fait essayer le nœud suivant de la liste ; une erreur
    **métier** (runtime, solde, dépôt existentiel) est propagée telle quelle,
    car un autre nœud donnerait le même verdict.
    """

    def __init__(self, binary: str, network: str) -> None:
        self._binary = binary
        self._network = network

    # Attributs lus par l'application (affichage, diagnostics).
    @property
    def network(self) -> str:
        return self._network

    @property
    def rpc_url(self) -> str | None:
        """Nœud actif — résolu à la lecture, sans sonde si le cache est chaud."""
        return cached_url() or (os.environ.get("RPC_URL") or None)

    def __getattr__(self, name: str):
        if name.startswith("_"):
            raise AttributeError(name)

        def call(*args, **kwargs):
            from g1cli import G1Cli, G1CliError

            last: BaseException | None = None
            tried: set[str] = set()
            for url in failover_urls():
                if url in tried:
                    continue
                tried.add(url)
                cli = G1Cli(binary=self._binary, network=self._network, rpc_url=url)
                try:
                    result = getattr(cli, name)(*args, **kwargs)
                    # Mémorise le nœud qui a RÉELLEMENT servi : sans cela,
                    # l'affichage (/api/system, bandeaux, pied de page) resterait
                    # figé sur un ancien nœud après une bascule réussie.
                    if url:
                        _cache["url"] = url
                        _cache["at"] = time.time()
                        _failures.pop(url, None)
                    return result
                except G1CliError as exc:
                    if not is_transport_error(exc):
                        raise
                    last = exc
                    invalidate(url)
                    print(f"[nodes] nœud injoignable ({url or 'endpoints intégrés'}) : "
                          f"{exc} — bascule sur le suivant", flush=True)
            raise last if last else G1CliError("aucun nœud RPC disponible")

        return call


def make_cli():
    """Client Ğ1cli de l'application (avec bascule si une liste est définie)."""
    return FailoverG1Cli(
        binary=os.environ.get("G1CLI_BIN", "/usr/local/bin/g1cli"),
        network=os.environ.get("G1_NETWORK", "gtest"),
    )
