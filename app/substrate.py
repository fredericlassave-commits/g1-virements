"""Envoi natif des virements sur Ğ1 mainnet — « Voie A ».

Un virement porte son libellé **on-chain**, dans un lot atomique :

    Utility.batch_all([
        Balances.transfer_keep_alive(dest, value)     # ou transfer_allow_death
        | UniversalDividend.transfer_ud_keep_alive(dest, value)   # ou transfer_ud
        System.remark_with_event(libellé)
    ])

`batch_all` est **tout-ou-rien** : jamais de transfert sans son mémo.

⚠️ `System.remark_with_event` (index 7) et NON `System.remark` (index 0) : c'est
le choix de Ğecko, vérifié le 17/12/2026 en comparant l'encodage composé aux
extrinsics réellement présents dans les blocs Ğ1 :

    on-chain            : 00 07 a8 <texte>
    System.remark       : 00 00 a8 <texte>   (ne correspond pas)
    System.remark_with_event : 00 07 a8 <texte>   ✅

`remark_with_event` émet en outre un événement `System.Remarked`, ce qui rend le
libellé visible par les explorateurs et Ğecko.

⚠️ Toutes les constantes ci-dessous proviennent d'une **introspection des
métadonnées Ğ1** (specName=g1, specVersion=1101, 17/12/2026) ; elles sont
utilisées à titre documentaire : la composition se fait par **nom d'appel**, la
bibliothèque résolvant elle-même les index.

Les lectures (solde, DU, dérivation d'adresse) restent assurées par Ğ1cli : ce
module ne fait QUE signer et soumettre.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any

from g1cli import MILLIUD_PER_CENTIUD

# ── Paramètres ──────────────────────────────────────────────────────────────
# Préfixe SS58 de Ğ1, mesuré le 17/12/2026 (system_properties ne l'expose PAS :
# il ne renvoie que tokenDecimals/tokenSymbol — un défaut à 42 donnerait de
# fausses adresses).
SS58_FORMAT = int(os.environ.get("SS58_FORMAT", "4450"))
DEFAULT_TIMEOUT = int(os.environ.get("SUBSTRATE_TIMEOUT", "120"))
# Le runtime n'expose aucune constante MaxRemarkLength : seule la limite de
# poids du bloc s'applique. On tronque donc défensivement.
MAX_REMARK_BYTES = int(os.environ.get("REMARK_MAX_BYTES", "256"))
ERA_PERIOD = int(os.environ.get("SUBSTRATE_ERA_PERIOD", "64"))

# Appels de transfert — (module, fonction) selon l'unité et `keep_alive`.
TRANSFER_CALLS: dict[tuple[str, bool], tuple[str, str]] = {
    ("g1", True): ("Balances", "transfer_keep_alive"),
    ("g1", False): ("Balances", "transfer_allow_death"),
    ("ud", True): ("UniversalDividend", "transfer_ud_keep_alive"),
    ("ud", False): ("UniversalDividend", "transfer_ud"),
}
MEMO_CALL = ("System", "remark_with_event")
BATCH_CALL = ("Utility", "batch_all")

# Une seule soumission à la fois : le nonce doit être lu et consommé sans course
# (le planificateur et les déclenchements manuels partagent le même compte).
_SUBMIT_LOCK = threading.Lock()

_TRANSPORT_HINTS = (
    "connection", "connect", "websocket", "ws ", "timed out", "timeout", "refused",
    "unreachable", "closed", "reset by peer", "broken pipe", "nodename",
    "getaddrinfo", "name or service not known", "temporary failure", "ssl", "tls",
    "handshake", "eof occurred", "network",
)


class NativeTransferError(RuntimeError):
    """Erreur métier : le runtime a refusé (ou refusera) la transaction."""

    # Lu par `nodes.is_transport_error()` : marque les erreurs qui justifient
    # d'essayer un autre nœud, sans dépendre du libellé du message.
    transport = False


class NativeTransportError(NativeTransferError):
    """Erreur réseau : un AUTRE nœud peut réussir → bascule."""

    transport = True


def available() -> bool:
    """True si `substrate-interface` est importable (diagnostic /api/system)."""
    try:
        import substrateinterface  # noqa: F401
    except Exception:  # noqa: BLE001
        return False
    return True


def _require_lib():
    try:
        from substrateinterface import Keypair, KeypairType, SubstrateInterface
    except ImportError as exc:  # pragma: no cover
        raise NativeTransferError(
            "substrate-interface est absent de l'image : "
            "TRANSFER_BACKEND=native est indisponible"
        ) from exc
    return Keypair, KeypairType, SubstrateInterface


def keypair(seed_hex: str):
    """Clé ed25519 depuis le seed hexadécimal stocké (64 caractères)."""
    Keypair, KeypairType, _ = _require_lib()
    return Keypair.create_from_seed(
        seed_hex, crypto_type=KeypairType.ED25519, ss58_format=SS58_FORMAT
    )


def build_batch(sub, dest: str, amount: int, unit: str, keep_alive: bool,
                label: str | None):
    """Compose `Utility.batch_all([transfert, mémo])` (ou le seul transfert).

    `amount` est en centièmes (centiĞ1 ou centiDU) — mêmes unités que la base.
    Pour l'unité `ud`, il est converti en **milliUD** comme le fait Ğ1cli.
    """
    try:
        module, function = TRANSFER_CALLS[(unit, bool(keep_alive))]
    except KeyError as exc:
        raise NativeTransferError(f"unité inconnue : {unit!r}") from exc

    value = amount * MILLIUD_PER_CENTIUD if unit == "ud" else amount
    transfer = sub.compose_call(call_module=module, call_function=function,
                                call_params={"dest": dest, "value": value})
    calls = [transfer]

    memo = (label or "").strip().encode("utf-8")[:MAX_REMARK_BYTES]
    if memo:
        calls.append(sub.compose_call(call_module=MEMO_CALL[0], call_function=MEMO_CALL[1],
                                      call_params={"remark": memo}))
    if len(calls) == 1:
        return transfer
    return sub.compose_call(call_module=BATCH_CALL[0], call_function=BATCH_CALL[1],
                            call_params={"calls": calls})


def _connect(url: str, timeout: int):
    _, _, SubstrateInterface = _require_lib()
    if not url:
        raise NativeTransferError(
            "envoi natif impossible : aucun nœud RPC défini (RPC_NODES ou RPC_URL)"
        )
    try:
        return SubstrateInterface(url=url, ss58_format=SS58_FORMAT,
                                  type_registry_preset=None, auto_discover=True)
    except Exception as exc:  # noqa: BLE001
        raise _classify(exc) from exc


def _classify(exc: BaseException) -> NativeTransferError:
    """Erreur réseau (bascule de nœud) ou erreur métier (verdict définitif) ?"""
    message = str(exc)
    lowered = message.lower()
    if isinstance(exc, (ConnectionError, TimeoutError, OSError)) and not isinstance(
            exc, NativeTransferError):
        return NativeTransportError(message)
    if any(hint in lowered for hint in _TRANSPORT_HINTS):
        return NativeTransportError(message)
    return NativeTransferError(message)


def raw_bytes(obj: Any) -> bytes:
    """Octets bruts d'un objet SCALE.

    `call.encode()` renvoie un `ScaleBytes` dont `.data` est un `bytearray`,
    mais l'extrinsèque signé expose un `ScaleBytes` imbriqué : on déroule donc
    jusqu'à trouver de vrais octets plutôt que de supposer une seule forme.
    """
    for _ in range(3):
        if isinstance(obj, (bytes, bytearray, memoryview)):
            return bytes(obj)
        nxt = getattr(obj, "data", None)
        if nxt is None:
            break
        obj = nxt
    raise NativeTransferError("impossible d'extraire les octets de l'extrinsèque signé")


def _sign(sub, call, seed: str, address: str):
    """Construit l'extrinsèque signé (nonce lu au dernier moment)."""
    pair = keypair(seed)
    nonce = None
    for reader in ("get_account_nonce",):
        fn = getattr(sub, reader, None)
        if fn is None:
            continue
        try:
            nonce = int(fn(address))
            break
        except Exception:  # noqa: BLE001
            nonce = None
    try:
        return sub.create_signed_extrinsic(call=call, keypair=pair, nonce=nonce,
                                           era={"period": ERA_PERIOD})
    except Exception as exc:  # noqa: BLE001
        raise _classify(exc) from exc


def preflight(url: str, seed: str, address: str, dest: str, amount: int, unit: str,
              keep_alive: bool, label: str | None) -> dict[str, Any]:
    """Signe SANS diffuser et fait valider l'extrinsèque par le nœud.

    `payment_queryInfo` fait vérifier au runtime toutes les signed extensions
    (dont `CheckMetadataHash`) sans rien soumettre : c'est le meilleur filet
    avant de manipuler des fonds réels.
    """
    sub = _connect(url, DEFAULT_TIMEOUT)
    call = build_batch(sub, dest, amount, unit, keep_alive, label)
    extrinsic = _sign(sub, call, seed, address)
    payload = raw_bytes(extrinsic)
    raw = "0x" + payload.hex()
    info: dict[str, Any] = {"url": url, "size": len(payload)}
    try:
        info["fee"] = sub.rpc_request("payment_queryInfo", [raw])["result"]["partialFee"]
    except Exception as exc:  # noqa: BLE001
        raise _classify(exc) from exc
    return info


def transfer_with_remark(url: str, seed: str, address: str, dest: str, amount: int,
                         unit: str, *, keep_alive: bool = False,
                         label: str | None = None,
                         timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Soumet le lot atomique (transfert + mémo) et attend l'inclusion."""
    with _SUBMIT_LOCK:
        sub = _connect(url, timeout)
        call = build_batch(sub, dest, amount, unit, keep_alive, label)
        extrinsic = _sign(sub, call, seed, address)
        started = time.time()
        try:
            receipt = sub.submit_extrinsic(extrinsic, wait_for_inclusion=True,
                                           wait_for_finalization=False)
        except Exception as exc:  # noqa: BLE001
            raise _classify(exc) from exc
        result = {
            "url": url,
            "size": len(raw_bytes(extrinsic)),
            "tx_hash": getattr(receipt, "extrinsic_hash", None),
            "block_hash": getattr(receipt, "block_hash", None),
            "elapsed": round(time.time() - started, 2),
            "memo": bool((label or "").strip()),
        }
        error = getattr(receipt, "error_message", None)
        if error:
            raise NativeTransferError(str(error))
        if hasattr(receipt, "is_success") and not receipt.is_success:
            raise NativeTransferError(
                f"extrinsèque inclus mais en échec : {result['tx_hash']}"
            )
        return result
