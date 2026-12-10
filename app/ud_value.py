"""Valeur courante du Dividende Universel (DU), lue directement sur la chaîne.

**Pourquoi ce module ?** Le pré-contrôle de solde d'un virement en DU a besoin
de l'équivalent en ĞT de `value_milliUD × UD / 1000` (extrinsèque
`universal_dividend.transfer_ud`). Or Ğ1cli 0.6.1 **n'expose pas** la valeur du
DU : `blockchain runtime-info` ne renvoie que les *paramètres* du pallet
(`ud_creation_period`, `square_money_growth_rate`, …) et l'API runtime
`universal_dividend_api` ne propose que `account_balances`.

**Comment ?** Lecture de la storage value `UniversalDividend.CurrentUd` par
JSON-RPC `state_getStorage` sur le pont RPC local (`RPC_URL`) — pont qui accepte
aussi bien `subxt` (Ğ1cli) qu'un client WebSocket direct.

- Clé = `twox128("UniversalDividend") ++ twox128("CurrentUd")` :
  `0x235cdca73b1fc4b26dd60639fe5bf213e693e94477a5a91aed0757f3de0b8168`
  (vérifiée le 10/12/2026 : renvoie `1285` centimes = 12.85 ĞT).
- Valeur = `Balance` SCALE = **u64 little-endian**, en centimes.

Recalcul de la clé (si le pallet était renommé) :
`twox128(x) = xxh64(x, seed=0) ‖ xxh64(x, seed=1)`, chaque moitié en
little-endian.

**Repli** — toute erreur (RPC indisponible, `RPC_URL` vide — cas Ğ1 mainnet via
endpoints publics —, valeur absente) renvoie `None` : l'appelant **ne
pré-contrôle alors pas** et le runtime reste seul juge.
"""
from __future__ import annotations

import json

# twox128("UniversalDividend") ++ twox128("CurrentUd")
CURRENT_UD_STORAGE_KEY = (
    "0x235cdca73b1fc4b26dd60639fe5bf213"
    "e693e94477a5a91aed0757f3de0b8168"
)


def current_ud_centimes(rpc_url: str | None, timeout: float = 8.0) -> int | None:
    """Valeur courante du DU en centimes, ou `None` si elle est illisible."""
    if not rpc_url:
        return None
    try:
        # Fourni par `uvicorn[standard]` (dépendance explicite dans requirements).
        from websockets.sync.client import connect
    except ImportError:  # pragma: no cover
        return None
    try:
        with connect(rpc_url, open_timeout=timeout) as ws:
            ws.send(json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "state_getStorage",
                "params": [CURRENT_UD_STORAGE_KEY],
            }))
            raw = ws.recv(timeout=timeout)
    except Exception:
        # Réseau, RPC, timeout, poignée de main : on renonce au pré-contrôle.
        return None
    try:
        result = json.loads(raw).get("result")
        if not result or result == "0x":
            return None
        data = bytes.fromhex(result[2:])
    except (ValueError, TypeError, AttributeError):
        return None
    if len(data) < 8:
        return None
    return int.from_bytes(data[:8], "little")
