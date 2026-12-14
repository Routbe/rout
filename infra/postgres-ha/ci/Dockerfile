# CI-only image: the repo-pinned PostgreSQL 18.1 plus pgBackRest from
# the PGDG apt repository already configured in the base image.
# This is NOT the production image. Production is a digest-pinned,
# Cosign-signed custom image (postgres + patroni + pgbackrest) built by
# the containers workflow; see ../README.md activation gate 1.
# pgBackRest must be >= 2.55, the first release with PostgreSQL 18
# support; run-ha-pitr.sh asserts that before proving anything.
FROM postgres:18.1

RUN apt-get update \
 && apt-get install -y --no-install-recommends pgbackrest \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/spool/pgbackrest /var/log/pgbackrest /etc/pgbackrest \
 && chown -R postgres:postgres /var/spool/pgbackrest /var/log/pgbackrest
