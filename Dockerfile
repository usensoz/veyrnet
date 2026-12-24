FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY scripts/retry-download.sh /tmp/retry-download.sh
RUN bash /tmp/retry-download.sh go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /veyrnetd ./cmd/veyrnetd && \
    CGO_ENABLED=0 go build -trimpath -o /veyrnet-relay ./cmd/veyrnet-relay && \
    install -d -m 0700 -o 65532 -g 65532 /rootfs/state
FROM scratch
COPY --from=build /veyrnetd /veyrnetd
COPY --from=build /veyrnet-relay /veyrnet-relay
COPY --from=build /rootfs/ /
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/veyrnet/
COPY licenses/ /usr/share/doc/veyrnet/licenses/
USER 65532:65532
ENV VEYRNET_STATE_DIR=/state
EXPOSE 8443/tcp
ENTRYPOINT ["/veyrnetd"]
CMD ["serve"]
