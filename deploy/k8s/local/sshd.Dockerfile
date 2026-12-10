# The local run's stand-in for the backup storage (plan K1, ruling R17, amendment W33): sshd on port 2222 and rsync,
# one user "backup", as a plain Docker container on the k3d cluster's network, outside the cluster like the real
# storage. deploy/k8s/local/run.sh builds it with no context, makes the host key and the backup's key in its own
# folder, copies the host's private key and the authorized key into /etc/ssh/local before the container starts, and
# hands the backup's key and the host key's known_hosts line to deploy/k8s/secrets.sh. docker cp keeps the Mac's
# owner, so the container gives both files to root before sshd starts: sshd refuses an authorized_keys file that
# belongs to anyone but root or the user.
#
# The pinned PostgreSQL image, which the Mac holds already, is the base, so the run adds no public image. apk fetches
# openssh-server and rsync from Alpine's mirror the first time; Alpine signs its packages.
FROM postgres:18-alpine@sha256:b6972e1115a4ff8eba5d7f7d19184926d1e16d7d1136ae1e1a7ebf286da0f015

# The account has no password ("*", which sshd does not take for a locked account); only the key logs in. The two
# folders are where backup.sh sends the dumps and the artefacts, under the user's home.
RUN apk add --no-cache openssh-server rsync \
 && adduser -D -s /bin/sh backup \
 && echo 'backup:*' | chpasswd -e \
 && mkdir -p /etc/ssh/local /home/backup/witnyx/db /home/backup/witnyx/artefacts/sha256 \
 && chown -R backup:backup /home/backup

ENTRYPOINT []
CMD ["/bin/sh", "-c", "chown root:root /etc/ssh/local/ssh_host_ed25519_key /etc/ssh/local/authorized_keys && chmod 0600 /etc/ssh/local/ssh_host_ed25519_key && chmod 0644 /etc/ssh/local/authorized_keys && exec /usr/sbin/sshd -D -e -p 2222 -h /etc/ssh/local/ssh_host_ed25519_key -o AuthorizedKeysFile=/etc/ssh/local/authorized_keys -o AllowUsers=backup -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o PermitRootLogin=no"]
