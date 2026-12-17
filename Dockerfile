FROM alpine:3.21 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch
ARG BIN=zig-out/bin/koop
COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY ${BIN} /usr/local/bin/koop
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/koop"]
