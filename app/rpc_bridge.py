"""Pont TCP local `127.0.0.1:9944` → `duniter-gtest:9944`.

POURQUOI CE PONT EXISTE
-----------------------
Ğ1cli s'appuie sur `subxt`, qui **refuse toute URL `ws://` non-loopback** :

    Rpc(ClientError(InsecureUrl("ws://duniter-gtest:9944")))

Vérifié le 09/12/2026 : le handshake WebSocket aboutit pourtant très bien
(`HTTP/1.1 101 Switching Protocols`, y compris avec `Host: duniter-gtest:9944`).
Le refus est donc **côté client**, pas côté nœud.

Le nœud Duniter ne servant pas de TLS, la seule façon de satisfaire ce contrôle
sans `network_mode: host` (qui casserait l'isolation réseau du conteneur exposé
sur Internet) est d'exposer le RPC du nœud **sur la loopback du conteneur
applicatif** : ce module crée ce pont.

La résolution DNS est refaite à **chaque connexion** : si le conteneur du nœud
est recréé avec une nouvelle adresse IP, le pont suit automatiquement.
"""
from __future__ import annotations

import asyncio
import os

LISTEN_HOST = os.environ.get("RPC_BRIDGE_LISTEN_HOST", "127.0.0.1")
LISTEN_PORT = int(os.environ.get("RPC_BRIDGE_LISTEN_PORT", "9944"))
TARGET_HOST = os.environ.get("RPC_BRIDGE_TARGET_HOST", "duniter-gtest")
TARGET_PORT = int(os.environ.get("RPC_BRIDGE_TARGET_PORT", "9944"))
CHUNK = 65536


async def _pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Recopie un flux vers l'autre, dans un sens."""
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError, OSError):
        pass
    finally:
        try:
            writer.close()
        except OSError:
            pass


async def _handle(client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
    """Ouvre une connexion vers le nœud puis fait dialoguer les deux flux."""
    try:
        target_reader, target_writer = await asyncio.open_connection(TARGET_HOST, TARGET_PORT)
    except OSError as exc:
        print(f"[rpc-bridge] {TARGET_HOST}:{TARGET_PORT} injoignable : {exc}", flush=True)
        client_writer.close()
        return
    await asyncio.gather(
        _pump(client_reader, target_writer),
        _pump(target_reader, client_writer),
    )


async def serve() -> None:
    """Démarre le pont (à lancer comme tâche asyncio dans la boucle d'uvicorn)."""
    server = await asyncio.start_server(_handle, LISTEN_HOST, LISTEN_PORT)
    print(
        f"[rpc-bridge] écoute {LISTEN_HOST}:{LISTEN_PORT} → {TARGET_HOST}:{TARGET_PORT}",
        flush=True,
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":  # exécution autonome (débogage)
    asyncio.run(serve())
