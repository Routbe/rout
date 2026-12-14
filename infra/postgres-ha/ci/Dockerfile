# CI-only image: the repo-pinned PostgreSQL 18.1 plus pgBackRest from
# the PGDG apt repository already configured in the base image.
# This is NOT the production image. Production is a digest-pinned,
# Cosign-signed custom image (postgres + patroni + pgbackrest) built by
# the containers workflow; see ../README.md activation gate 1.
# pgBackRest must be >= 2.55, the first release with PostgreSQL 18
# support; run-ha-pitr.sh asserts that before proving anything.
# linux/amd64 manifest digest, see infra/supply-chain/pins.json.
FROM --platform=linux/amd64 postgres:18.1@sha256:2ccc3d98b960df5ed1ee2d32d3d5338a3c688cf899c0e951ce6d45fb07395abc

RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbackrest \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/spool/pgbackrest /var/log/pgbackrest /etc/pgbackrest \
 && chown -R postgres:postgres /var/spool/pgbackrest /var/log/pgbackrest
