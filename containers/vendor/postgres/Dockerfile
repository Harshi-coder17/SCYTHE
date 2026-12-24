# Preserve the official PostgreSQL 16 entrypoint and data layout.
FROM postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93

# Upstream ships a Go gosu binary and points su-exec at it. Alpine's native
# su-exec implements the same user[:group] command interface used on startup.
RUN apk upgrade --no-cache \
    && apk add --no-cache su-exec \
    && test -x /sbin/su-exec \
    && rm /usr/local/bin/gosu /usr/local/bin/su-exec

# Keep the deletion in a committed layer so image inventory scanners see
# the original file's whiteout before the compatibility link is created.
RUN ln -s /sbin/su-exec /usr/local/bin/gosu
