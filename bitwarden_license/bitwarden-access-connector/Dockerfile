# Packages the bwac that build-access-connector.yml builds. The context holds one binary per
# platform, at linux/amd64/bwac and linux/arm64/bwac. The binaries link against glibc, and the
# arm64 one needs 2.39 or later.

FROM cgr.dev/chainguard/wolfi-base@sha256:be019c1c74fe69204a42c4e10bc4d886a49bf5403ffa74374ef7baa408fc9a26

ARG TARGETPLATFORM

LABEL com.bitwarden.product="bitwarden"

RUN apk add --no-cache bash openssh-client tini \
    && addgroup -S -g 10001 bwac \
    && adduser -S -D -H -u 10001 -G bwac -s /sbin/nologin bwac \
    && install -d -m 0755 /etc/bwac /opt/bwac/scripts

COPY --chmod=0755 ${TARGETPLATFORM}/bwac /usr/local/bin/bwac

USER 10001:10001

# bwac doesn't reap the processes a killed script leaves behind, so it can't be PID 1.
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/bwac"]
CMD ["run"]
