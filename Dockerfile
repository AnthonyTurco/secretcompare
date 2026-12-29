# Build the checksummed executables with scripts/build-release.sh first.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
ARG VERSION
ARG REVISION
ARG SOURCE=https://github.com/AnthonyTurco/secretcompare
LABEL org.opencontainers.image.title="Secret Compare" \
      org.opencontainers.image.source=$SOURCE \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.description="Read-only AWS Secrets Manager and Azure Key Vault reuse scanner"
COPY --chmod=0555 dist/secretcompare-linux-${TARGETARCH} /secretcompare
COPY dist/secretcompare-licenses.tar.gz /licenses.tar.gz
ENV HOME=/home/nonroot SECRETCOMPARE_CONTAINER=1
USER 65532:65532
EXPOSE 8787
ENTRYPOINT ["/secretcompare"]
