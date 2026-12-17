FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Europe/Paris

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY app/requirements.txt /app/requirements.txt
# `substrate-interface` tire des extensions Rust compilées (ed25519-zebra,
# sr25519, scalecodec) : si aucune roue compatible n'existe pour cette
# plateforme, on veut l'apprendre AU BUILD, pas au premier virement.
RUN pip install --no-cache-dir -r /app/requirements.txt \
 && python -c "import substrateinterface, ed25519_zebra, scalecodec; print('dépendances natives OK')"

# Ğ1cli — DEUX builds, car le RUNTIME EST FIGÉ À LA COMPILATION : un binaire
# « gtest » ne sait pas opérer sur Ğ1 mainnet, et inversement. L'option `-n` ne
# change que les points d'accès, jamais le runtime compilé.
#   - gtest 0.6.1      → réseau ĞTest (défaut, développement/validation)
#   - g1    1.0.0-RC2  → réseau Ğ1 mainnet
# Le binaire réellement exécuté est choisi à l'exécution par /usr/local/bin/g1cli
# d'après G1_NETWORK. Les DEUX empreintes sont vérifiées : le build échoue sinon.
COPY vendor/g1cli-gtest-0.6.1 /opt/g1cli/g1cli-gtest-0.6.1
COPY vendor/g1cli-g1-1.0.0-RC2 /opt/g1cli/g1cli-g1-1.0.0-RC2
COPY vendor/g1cli-selector.sh /usr/local/bin/g1cli
RUN chmod +x /opt/g1cli/g1cli-gtest-0.6.1 /opt/g1cli/g1cli-g1-1.0.0-RC2 /usr/local/bin/g1cli \
 && echo "1c70ea205ce7c15f880460fb9488c8ddb542ae9d40d7bea2414af70de6b63b6f  /opt/g1cli/g1cli-gtest-0.6.1" | sha256sum -c - \
 && echo "9862336992c9a2396923c0b7cbf581ad2a16bedb8963cc20ac04ba72239dea4f  /opt/g1cli/g1cli-g1-1.0.0-RC2" | sha256sum -c -

COPY app/ /app/
RUN chmod -R a+rX /app

# UID/GID alignés sur l'utilisateur hôte propriétaire du volume de données
# (1000 par défaut) : le répertoire monté sur /data lui appartient côté hôte —
# sans cet alignement, SQLite ne peut pas créer app.db.
RUN (getent group 1000 >/dev/null || groupadd -g 1000 app) \
 && (getent passwd 1000 >/dev/null || useradd -u 1000 -g 1000 -M -s /usr/sbin/nologin app) \
 && mkdir -p /data \
 && chown -R 1000:1000 /data

USER 1000:1000

EXPOSE 8086
# Bind 0.0.0.0 DANS le conteneur (nécessaire pour le port publishing Docker) ;
# l'exposition sur l'hôte reste limitée à 127.0.0.1 par docker-compose.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8086"]
