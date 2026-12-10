#!/bin/sh
# Sélecteur de binaire Ğ1cli — le RUNTIME est figé à la compilation.
#
#   G1_NETWORK=gtest → Ğ1cli 0.6.1-gtest     (réseau ĞTest, développement)
#   G1_NETWORK=g1    → Ğ1cli 1.0.0-g1-RC2    (réseau Ğ1 mainnet)
#
# `-n/--network` ne fait que changer les points d'accès RPC/indexer : il ne peut
# PAS faire opérer un binaire « gtest » sur Ğ1 (metadata/runtime différents).
# Le choix du binaire est donc nécessairement lié au réseau cible.
set -e
case "${G1_NETWORK:-gtest}" in
  g1|mainnet) BIN="/opt/g1cli/g1cli-g1-1.0.0-RC2" ;;
  gtest)      BIN="/opt/g1cli/g1cli-gtest-0.6.1" ;;
  *)
    echo "g1cli-selector : G1_NETWORK='${G1_NETWORK}' inconnu (attendu : gtest ou g1)" >&2
    exit 64
    ;;
esac
exec "$BIN" "$@"
