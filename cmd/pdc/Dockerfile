FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk update && apk upgrade
RUN apk add openssh

WORKDIR /tmp/scratch
RUN mkdir ./etc \
    && mkdir ./tmp \
    && chown 10001:10001 ./tmp \
    && echo 'pdcagent:x:10001:10001::/tmp:' > ./etc/passwd \
    && echo 'pdcagent:x:10001:' > ./etc/group

FROM scratch
COPY --from=build /tmp/scratch /
COPY --from=build /usr/bin/ssh /usr/bin/ssh
COPY --from=build /lib/ld-musl-aarch64.so.1 /lib/ld-musl-aarch64.so.1
COPY --from=build /usr/lib/libcrypto.so.3 /usr/lib/libcrypto.so.3
COPY --from=build /usr/lib/libz.so.1 /usr/lib/libz.so.1
COPY --from=build /etc/ssl /etc/ssl
COPY pdc /usr/bin/pdc

USER 10001:10001
WORKDIR /tmp

ENTRYPOINT ["/usr/bin/pdc"]
LABEL org.opencontainers.image.source="https://github.com/grafana/pdc-agent"
