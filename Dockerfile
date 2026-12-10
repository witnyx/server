# The Witnyx server image: the server's jar on Eclipse Temurin's Java runtime, run as a non-root user, with LICENSE and
# NOTICE in /usr/share/doc/witnyx-server. Build the jar and the NOTICE first; this image only copies them:
# deploy/build-image.sh does both. By hand: pnpm --dir web install --frozen-lockfile and
# pnpm --dir web run build (the web app, which the jar holds), then mvn -q verify, then
# bash scripts/notice.sh build target/witnyx-cloud.jar web/dist/.vite/license.md target/NOTICE.
# The base image is pinned by digest; it is multi-architecture, so --platform linux/amd64 works from an ARM Mac.
FROM eclipse-temurin:25-jre-noble@sha256:22979b66470fe2b26bfe2716793388ddcc131cc6965772f1d0383c8154138fdd

RUN groupadd --system --gid 10001 witnyx \
 && useradd --system --uid 10001 --gid witnyx --home-dir /nonexistent --shell /usr/sbin/nologin witnyx \
 && mkdir -p /var/lib/witnyx/artefacts /app \
 && chown -R witnyx:witnyx /var/lib/witnyx

COPY LICENSE target/NOTICE /usr/share/doc/witnyx-server/
COPY target/witnyx-cloud.jar /app/witnyx-cloud.jar

# VERSION and REVISION come from the build: the release passes its version and commit, deploy/build-image.sh the tag
# part of IMAGE_TAG and the checkout's commit. com.witnyx.core-version is pom.xml's <witnyx-core.version>: change both
# together (DeploymentFilesTest checks it).
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/witnyx/server" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.title="Witnyx server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      com.witnyx.core-version="0.4.2"

USER 10001:10001
WORKDIR /app
EXPOSE 8080

# The heap is 60% of the container's memory limit (compose.yaml: 2 GiB for the app, so about 1.2 GiB). The rest is the
# JVM's own memory and the uploads spooled in /tmp, which count against the same limit (plan C5B1, amendment A11).
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=60", "-XX:+ExitOnOutOfMemoryError", "-jar", "/app/witnyx-cloud.jar"]
