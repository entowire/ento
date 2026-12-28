# ento in a container: only the static binary, no shell or distribution.
# Build with build-image.sh, which puts the binary for each architecture next to this file.
FROM scratch
ARG TARGETARCH
COPY LICENSE NOTICES /
COPY ento-${TARGETARCH} /ento
VOLUME /var/lib/ento
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/ento", "status"]
ENTRYPOINT ["/ento"]
CMD ["up"]
