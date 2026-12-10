# The ops image (plan K1, ruling R8): the database's own pinned image, so psql and pg_dump match the server's major
# version, plus rsync, the SSH client and curl. It holds the nightly backup and the three daily checks. The
# build context is this folder: docker buildx build --platform linux/amd64 -t witnyx-ops:TAG --load deploy/k8s/ops
FROM postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015

# Alpine's packages are signed, but not pinned by digest. OpsScriptsTest checks that only these three are added.
RUN apk add --no-cache rsync openssh-client curl

# Owned by root and not writable by the user that runs them.
COPY --chmod=0555 backup.sh freshness.sh ledger-check.sh radar-check.sh /usr/local/bin/

# postgres, by number, so a pod's runAsNonRoot can check it.
USER 70:70

# The base image's entrypoint would start a database server. This image starts nothing by itself: each CronJob names
# its script as the container's command. Without one it fails with one line, so a job that forgot it cannot pass.
ENTRYPOINT []
CMD ["/bin/sh", "-c", "echo 'witnyx-ops: FAILED: no command; run /usr/local/bin/backup.sh, freshness.sh, ledger-check.sh or radar-check.sh' >&2; exit 1"]
