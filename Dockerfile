ARG SWIFT_VERSION=5.10

FROM swift:${SWIFT_VERSION}-jammy AS build
WORKDIR /src
# The manifest declares the test targets, so their directories must exist.
COPY Package.swift ./
COPY Sources ./Sources
COPY Tests ./Tests
RUN swift build -c release --product aigatewayd \
    && cp "$(swift build -c release --show-bin-path)/aigatewayd" /aigatewayd

FROM swift:${SWIFT_VERSION}-jammy-slim
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin aigateway
COPY --from=build /aigatewayd /usr/local/bin/aigatewayd
USER 10001
# A loopback-only listener is unreachable from outside the container.
# Publish the port on the host's loopback interface unless a reverse proxy
# with TLS and authentication sits in front.
ENV AIGATEWAY_SERVER_LOOPBACK_ONLY=false
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/aigatewayd"]
