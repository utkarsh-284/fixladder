#!/bin/sh
# Entry point for the fixladder image.
#
# A container started with `docker run --rm` begins with an empty risk-data cache, and
# `scan` refuses to rank without EPSS and KEV. So before `scan` or `pipeline`, fetch the data
# if the cache does not hold it. To keep it between runs, mount a volume at the cache path:
#   docker run --rm -v fixladder-cache:/tmp/fixladder-cache -v "$PWD:/src" fixladder scan /src
set -e

case "$1" in
  scan|pipeline)
    if ! fixladder fetch --status >/dev/null 2>&1; then
      fixladder fetch
    fi
    ;;
esac

exec fixladder "$@"
