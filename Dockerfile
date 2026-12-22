FROM golang:1.25-bookworm AS osv
ENV GOTOOLCHAIN=auto
RUN go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.7.1

FROM node:26-bookworm-slim
ARG WITH_GARAK=0
ARG PROMPTFOO_VERSION=0.126.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv python3-pip ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g promptfoo@${PROMPTFOO_VERSION} \
 && python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"
COPY --from=osv /go/bin/osv-scanner /usr/local/bin/osv-scanner
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir ".[static]" \
 && if [ "$WITH_GARAK" = "1" ]; then pip install --no-cache-dir ".[garak]"; fi
WORKDIR /work
RUN chown node:node /work
# Writable for any --user; tools keep caches in HOME.
ENV HOME=/tmp
USER node
ENTRYPOINT ["owasp-llm-scan"]
CMD ["--help"]
