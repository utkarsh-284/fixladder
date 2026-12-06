# fixladder in a container: nothing to install but Docker.
#
#   docker build -t fixladder .
#   docker run --rm -v "$PWD:/src" fixladder scan /src
#
# The report lands in ./fixladder-report on your machine. On Linux, add
# `--user "$(id -u):$(id -g)"` so the files it writes belong to you.
#
# Base images are pinned by digest, not only by tag: a tag can be re-pointed at a different
# image, a digest cannot. Both are Debian bookworm, so the Node binary copied from the
# official Node image runs on the Python one.

FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# git: the secrets check reads the files git tracks, and SARIF paths are made relative to the
# repository. The scanned folder is mounted from the host and owned by another user, which git
# refuses by default ("dubious ownership"); without the safe.directory line the secrets check
# would quietly fall back to reading every file on disk.
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system safe.directory '*'

# Node runs the JavaScript half of the ladder's layer-4 probes (fixladder/jsprobe.js).
COPY --from=node /usr/local/bin/node /usr/local/bin/node

WORKDIR /opt/fixladder
COPY pyproject.toml README.md LICENSE ./
COPY fixladder ./fixladder
# Semgrep is pinned so the same commit gives the same verdict, as in the GitHub Action.
RUN pip install --no-cache-dir --disable-pip-version-check . "semgrep==1.177.0"

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh \
    && useradd --create-home --uid 10001 fixladder

# A cache path any user id can write, so `--user "$(id -u):$(id -g)"` works too.
ENV FIXLADDER_CACHE_DIR=/tmp/fixladder-cache \
    PYTHONUNBUFFERED=1

USER fixladder
WORKDIR /src
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["--help"]
