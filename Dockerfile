# Built by goreleaser (dockers_v2): each per-platform build context holds only
# that platform's prebuilt binary as <os>/<arch>/any-secrets, so nothing runs here.
ARG DISTROLESS=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM ${DISTROLESS}
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/any-secrets /any-secrets
USER nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/any-secrets"]
CMD ["serve"]
