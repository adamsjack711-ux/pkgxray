FROM node:24-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20

RUN apt-get update \
    && apt-get install -y --no-install-recommends coreutils passwd strace tar util-linux \
    && useradd --uid 10001 --create-home --home-dir /home/pkgxray --shell /usr/sbin/nologin pkgxray \
    && rm -rf /var/lib/apt/lists/*

COPY --from=docker.io/cloudflare/sandbox:1.0.3@sha256:fc1740c3cba26461f0ab1771287c84018ab2cca43a70ebb823087c85d780aaec /usr/local/bin/sandbox-shim /usr/local/bin/sandbox-shim
COPY container/runner.mjs /opt/pkgxray/runner.mjs

RUN chmod 0555 /opt/pkgxray/runner.mjs /usr/local/bin/sandbox-shim \
    && mkdir -p /work \
    && chmod 0755 /work

ENTRYPOINT ["sleep", "infinity"]
