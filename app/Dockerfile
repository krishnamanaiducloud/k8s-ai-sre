# syntax=docker/dockerfile:1.14
#
# K8s AI SRE production image.
#
# Default build:
#   docker build -t k8s-ai-agent:tag ./app
# Produces the hardened core runtime with kubectl, helm, and Trivy scanner
# tooling for CVE/SBOM workflows. Optional ML/RAG dependencies remain out.
#
# Optional targets:
#   --target full      Debian-based image with local ML/RAG packages
#   --target debug     core runtime with debug logging and Python fault traces
# Helm is included in every image. To build without embedded Trivy:
#   --build-arg INSTALL_TRIVY=0

ARG PYTHON_RUNTIME_IMAGE=python:3.15.3-alpine3.25@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
ARG PYTHON_FULL_IMAGE=python:3.12-slim
ARG APP_VERSION=3.1.11

FROM ${PYTHON_RUNTIME_IMAGE} AS browser-assets
COPY static/ /ui/
RUN --mount=type=bind,source=build,target=/asset-build \
    python -B /asset-build/bundle_ui.py /ui

# --- Stage 1a: helm built from the official source tag with patched Go module
# deps. Upstream release binaries still ship vulnerable oras-go (CVE-2026-50163),
# so we bump it here (same upstream source, newer deps).
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS helm-builder

ARG BUILDARCH
ARG TARGETARCH
ARG HELM_VERSION=v4.3.3
ARG ORAS_VERSION=v2.6.2
ARG XCRYPTO_VERSION=v0.60.0
ARG XNET_VERSION=v0.64.0
ARG XTEXT_VERSION=v0.44.0
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOMAXPROCS=2 GOPROXY=${GOPROXY}

RUN set -eux; \
    apk add --no-cache git curl; \
    for i in 1 2 3; do \
      git clone --depth 1 --branch "${HELM_VERSION}" https://github.com/helm/helm /src && break || { sleep 10; rm -rf /src; }; \
    done; \
    if [ ! -d /src ]; then \
      curl -fsSL "https://codeload.github.com/helm/helm/tar.gz/refs/tags/${HELM_VERSION}" -o /tmp/src.tgz; \
      mkdir -p /src; tar -xzf /tmp/src.tgz -C /src --strip-components=1; \
    fi; \
    cd /src; \
    GOFLAGS=-mod=mod GOWORK=off go get \
      "oras.land/oras-go/v2@${ORAS_VERSION}" \
      "golang.org/x/crypto@${XCRYPTO_VERSION}" \
      "golang.org/x/net@${XNET_VERSION}" \
      "golang.org/x/text@${XTEXT_VERSION}"; \
    SHA="$(git rev-parse HEAD 2>/dev/null || echo "${HELM_VERSION}")"; \
    GOFLAGS=-mod=mod GOWORK=off CGO_ENABLED=0 GOARCH="${TARGETARCH}" go build -mod=mod \
      -ldflags "\
        -X helm.sh/helm/v4/internal/version.version=${HELM_VERSION} \
        -X helm.sh/helm/v4/internal/version.gitCommit=${SHA} \
        -X helm.sh/helm/v4/internal/version.gitTreeState=clean" \
      -o /out/helm ./cmd/helm; \
    if [ "$BUILDARCH" = "$TARGETARCH" ]; then /out/helm version --short; fi


# --- Stage 1b: Trivy built from the latest official source tag. Its upstream
# release is built with the compatible security updates listed below.
# Needs GOEXPERIMENT=jsonv2 per upstream goreleaser config.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS trivy-builder

ARG BUILDARCH
ARG TARGETARCH
ARG TRIVY_VERSION=0.77.0
ARG INSTALL_TRIVY=1
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOMAXPROCS=1 GOMEMLIMIT=1200MiB GOPROXY=${GOPROXY}

RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build set -eux; \
    mkdir -p /out; \
    if [ "$INSTALL_TRIVY" = "1" ]; then \
      apk add --no-cache git curl; \
      for i in 1 2 3; do \
        git clone --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy /src && break || { sleep 10; rm -rf /src; }; \
      done; \
      if [ ! -d /src ]; then \
        curl -fsSL "https://codeload.github.com/aquasecurity/trivy/tar.gz/refs/tags/v${TRIVY_VERSION}" -o /tmp/src.tgz; \
        mkdir -p /src; tar -xzf /tmp/src.tgz -C /src --strip-components=1; \
      fi; \
      cd /src; \
      GOFLAGS=-mod=mod GOWORK=off go get \
        "golang.org/x/crypto@v0.60.0" \
        "golang.org/x/net@v0.64.0" \
        "github.com/klauspost/compress@v1.20.2" \
        "go.opentelemetry.io/otel@v1.48.0" \
        "go.opentelemetry.io/otel/sdk@v1.48.0" \
        "go.opentelemetry.io/otel/trace@v1.48.0" \
        "go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc@v1.48.0" \
        "go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0" \
        "go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0"; \
      GOFLAGS=-mod=mod GOWORK=off GOTOOLCHAIN=local GOEXPERIMENT=jsonv2 \
        CGO_ENABLED=0 GOARCH="${TARGETARCH}" go build -mod=mod \
        -ldflags "-s -w -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" \
        -o /out/trivy ./cmd/trivy; \
      if [ "$BUILDARCH" = "$TARGETARCH" ]; then TRIVY_SKIP_VERSION_CHECK=true /out/trivy version; fi; \
    fi


# Build the official client entry point against the released Kubernetes client
# modules. Keep the module minor/patch aligned with the pinned kubectl source.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS kubectl-builder
ARG TARGETARCH
ARG BUILDARCH
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOMAXPROCS=2 GOPROXY=${GOPROXY}
WORKDIR /src
ADD --checksum=sha256:b9660b8cacc734cf667f56fd55ae622e8f829536ac18aadf5fb1db0f8eb7edd5 https://raw.githubusercontent.com/kubernetes/kubernetes/v1.36.8/cmd/kubectl/kubectl.go /src/main.go
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    set -eu; go mod init k8s-ai-sre/tools/kubectl; \
    go get k8s.io/kubectl@v0.36.8 k8s.io/client-go@v0.36.8 k8s.io/component-base@v0.36.8 \
      golang.org/x/net@v0.64.0 golang.org/x/crypto@v0.60.0 golang.org/x/sys@v0.50.0 golang.org/x/text@v0.44.0 \
      go.opentelemetry.io/otel@v1.48.0 go.opentelemetry.io/otel/trace@v1.48.0; \
    go mod tidy; go mod verify; \
    CGO_ENABLED=0 GOARCH="$TARGETARCH" go build -trimpath \
      -ldflags "-s -w -X k8s.io/client-go/pkg/version.gitVersion=v1.36.8 -X k8s.io/component-base/version.gitVersion=v1.36.8" \
      -o /out/kubectl .; \
    if [ "$BUILDARCH" = "$TARGETARCH" ]; then /out/kubectl version --client; fi

# Build SQLite 3.55.0 with 13 pinned upstream backports, keeping the upstream ABI.
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:0832f44406b8c9adac5783a829e2cae1daa7a7f32f56e61135f13151995385fc AS sqlite-build
RUN apk add --no-cache build-base sqlite-libs=3.55.0-r0 readline-dev patch binutils python3 tcl-dev unzip gawk
WORKDIR /build
ADD --checksum=sha256:1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8 https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz sqlite.tgz
ADD --checksum=sha256:4830e2ce627094be922e9f6ecb76eebd2bfa0cd7b380bb9082512959c3e95cce https://github.com/sqlite/sqlite/commit/3504ed01978e059f6cdc1610d91e6ce77b59cd2b.patch 152923.patch
ADD --checksum=sha256:e3b32a94be1f904b073bf45bd0dbac19dab23658bd010dc464d67e19dced9efb https://github.com/sqlite/sqlite/commit/028c36f0c9d947aae67fe00aa37b7464c6596d7a.patch 154741.patch
ADD --checksum=sha256:104d79ae121b5c9736413ecf684a8fbcd7ac81f7969617983434aeb9f69cc1c0 https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e.patch 154740.patch
ADD --checksum=sha256:0a0e696633ed80f934a94b218636d4f70d02eb590c64a2601f0621007e4aa126 https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a.patch 154739.patch
ADD --checksum=sha256:6943d501ffd58b7ba814f1eb0fc9d2ed1bfe6c6ff6e138620499473d6246441c https://github.com/sqlite/sqlite/commit/ef6e3bae4ef5aa837eb6a0eee60c2a570c1bfe78.patch follow-recursive-fts5-content-table.patch
ADD --checksum=sha256:67590ed435cbaa0acc49bc6c4543d0e26af18e646a6e7b1eaa53417e8e270dd7 https://github.com/sqlite/sqlite/commit/f9cbbafe7690782bd10369169e0576fbdc771180.patch follow-fts5-content-rowid-check.patch
ADD --checksum=sha256:2a4dbe9a39435fb23400dbd83fb1e37953dfe7287452bbde452c293968fcfddb https://github.com/sqlite/sqlite/commit/64d79a5962b8ab0dbc77526a41efdc3002c740b6.patch follow-result-value-no-pointer.patch
ADD --checksum=sha256:8c8d21165c63f22890c2c5e54907fd8d9f1fffbea5da35777948ca2069b5b639 https://github.com/sqlite/sqlite/commit/ba0c2b9d4a8f3a74f72b5b6ba05bfc3b711740ed.patch follow-fts5-aux-cursor-eof-recheck.patch
ADD --checksum=sha256:48ae7003a9165176f90a968be0ac385c9d143d5117a3415f5871e4b757eec44a https://github.com/sqlite/sqlite/commit/16f67c7617d001c700c2d21720dd835aeca9239c.patch token-eof.patch
ADD --checksum=sha256:71c0fb95364b6d4105da06a99e634e9077233d4828e9fe224ce7fa5a3453b1e5 https://github.com/sqlite/sqlite/commit/a15b130777d681d6c5c4667282cc16cc1190ae36.patch index-colset.patch
ADD --checksum=sha256:5d829aa64862b16cd30631b2ecae5243515742ee7491af423df654412dc89dc3 https://github.com/sqlite/sqlite/commit/152da2a6123ffc311ffdf24a843fe0f3360a43c0.patch merge-64.patch
ADD --checksum=sha256:2b8a416fb8b7161e41a938ca06d777fa08f6764fcfc0a9cc56fb8b762ae3ee68 https://github.com/sqlite/sqlite/commit/9191c5ff8636ffec6551f95038c2975f102153c0.patch index-overread.patch
ADD --checksum=sha256:9c812337be3f1064434fa410d861e87d78ce400a34472aebd883b3a41eaa1a8f https://github.com/sqlite/sqlite/commit/e11b6757431909b93c13ba7b7787669251cf0a35.patch vocab-uaf.patch
COPY build/sqlite/apply-sqlite.py build/sqlite/compile.sh build/sqlite/verify.sh ./
RUN --network=none sh compile.sh && sh verify.sh

FROM cgr.dev/chainguard/python:latest-dev@sha256:a39dc6173d8f219078896da3de7c3caa428688c378a97962e5b9d0b93e659431 AS deps
USER root
RUN python -m venv /opt/venv && /opt/venv/bin/python -m pip install --no-cache-dir --no-compile \
      "fastapi>=0.168.3" "uvicorn[standard]>=0.52.0" "pydantic>=2.13.4" "requests>=2.34.2" \
      "certifi>=2026.10.18" "urllib3>=2.8.0" "soupsieve>=3.0.2" \
      "beautifulsoup4>=4.15.0" "cryptography>=49.0.0" "PyJWT[crypto]>=2.15.0" "pyyaml>=6.0.3" "mcp>=2.2.0,<3.0.0" \
      "prometheus-client>=0.26.0" && /opt/venv/bin/python -m pip check && /opt/venv/bin/python -m pip uninstall -y pip
RUN mkdir -p /seed/data/.cache/trivy /seed/home/sre

# The Python runtime has no shell, wget, BusyBox or developer toolchain.
FROM cgr.dev/chainguard/python:latest@sha256:07604424bf6426df2ad2f71f054ffa896a2a3a5a030a90cbcb6e79d1ae787b86 AS core
COPY --from=deps /opt/venv /opt/venv
COPY --from=deps --chown=65532:65532 /seed/ /
COPY --from=sqlite-build /pkg/usr/lib/libsqlite3.so.3.55.0 /usr/lib/libsqlite3.so.3.55.0
ENV PATH=/opt/venv/bin:/usr/local/bin:/usr/bin:/bin
USER 65532:65532
RUN ["/opt/venv/bin/python", "-IBc", "import ssl, sqlite3, sys, hashlib, pathlib, fastapi, uvicorn, mcp, cryptography; assert ssl.OPENSSL_VERSION.split()[1] == '4.0.5' and sqlite3.sqlite_version == '3.55.0'; assert hashlib.sha256(pathlib.Path('/usr/lib/python3.15/http/client.py').read_bytes()).hexdigest() == '3fb24aa27018252f986a06f1269b8c8d237d502f6607299efb86d48b136382d5'; assert hashlib.sha256(pathlib.Path('/usr/lib/python3.15/ssl.py').read_bytes()).hexdigest() == '5ac78b5a6023502f4e70b801b6b26c90b63356f5869cfca877807d35605312d3'"]
COPY --from=helm-builder /out/helm /usr/local/bin/helm
COPY --from=trivy-builder /out/ /usr/local/bin/
COPY --from=kubectl-builder /out/kubectl /usr/local/bin/kubectl

ARG CACHEBUST=1
WORKDIR /app
COPY --chmod=u=rwX,go=rX *.py k8s-remote-agent.yaml /app/
COPY --chmod=u=rwX,go=rX routers/ /app/routers/
COPY --chmod=u=rwX,go=rX pipeline_factory/ /app/pipeline_factory/
COPY --chmod=u=rwX,go=rX platform_blueprint_studio/ /app/platform_blueprint_studio/
COPY --chmod=u=rwX,go=rX --from=browser-assets /ui/ /app/static/

LABEL maintainer="AI SRE Platform" description="Kubernetes AI SRE Agent - hardened core runtime"
ARG APP_VERSION
LABEL org.opencontainers.image.version=$APP_VERSION
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_VERSION=$APP_VERSION \
    HOME=/home/sre \
    TRIVY_CACHE_DIR=/data/.cache/trivy

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).close()"]

ENTRYPOINT ["python", "/app/runtime_entrypoint.py"]
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]


# --- Stage 3: Debian core for opt-in full ML/RAG image ---
FROM ${PYTHON_FULL_IMAGE} AS full-core

RUN apt-get update && apt-get upgrade -y --no-install-recommends \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

LABEL maintainer="AI SRE Platform"
LABEL description="Kubernetes AI SRE Agent - full optional ML/RAG runtime"

COPY requirements.txt /tmp/requirements.txt
RUN python -m pip install --no-cache-dir --upgrade --root-user-action=ignore pip "setuptools>=84.1.0" wheel \
 && pip install --no-cache-dir --no-compile --root-user-action=ignore \
       fastapi 'uvicorn[standard]' pydantic requests 'certifi>=2026.10.18' 'urllib3>=2.8.0' 'soupsieve>=3.0.2' \
       beautifulsoup4 'cryptography>=50.0.0' 'PyJWT[crypto]>=2.15.0' pyyaml 'mcp>=2.2.0,<3.0.0' \
      prometheus-client \
 && python -m pip check \
 && rm -rf /root/.cache /tmp/*

COPY --from=helm-builder /out/helm /usr/local/bin/helm
COPY --from=trivy-builder /out/ /usr/local/bin/
COPY --from=kubectl-builder /out/kubectl /usr/local/bin/kubectl

ARG CACHEBUST=1
WORKDIR /app
COPY *.py k8s-remote-agent.yaml /app/
COPY routers/ /app/routers/
COPY pipeline_factory/ /app/pipeline_factory/
COPY platform_blueprint_studio/ /app/platform_blueprint_studio/
COPY --from=browser-assets /ui/ /app/static/

RUN useradd -r -m -s /bin/false sre \
 && mkdir -p /data /data/.cache/trivy \
 && chown -R sre:sre /data /app /home/sre

USER sre

ARG APP_VERSION
LABEL org.opencontainers.image.version=$APP_VERSION
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_VERSION=$APP_VERSION \
    HOME=/home/sre \
    TRIVY_CACHE_DIR=/data/.cache/trivy

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).close()"]

ENTRYPOINT ["python", "/app/runtime_entrypoint.py"]
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]


# --- Stage 4: opt-in full image with local ML/RAG packages ---
FROM full-core AS full

USER root

ENV HF_HOME=/opt/huggingface \
    SENTENCE_TRANSFORMERS_HOME=/opt/sentence-transformers

RUN apt-get update && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends build-essential \
 && pip install --no-cache-dir --no-compile --root-user-action=ignore \
      torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir --no-compile --root-user-action=ignore \
      sentence-transformers transformers \
      scikit-learn numpy \
  && python -m pip install --no-cache-dir --upgrade --root-user-action=ignore "setuptools>=84.1.0" \
 && python -m pip check \
 && mkdir -p "$HF_HOME" "$SENTENCE_TRANSFORMERS_HOME" \
 && python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2', trust_remote_code=False)" \
 && chown -R sre:sre "$HF_HOME" "$SENTENCE_TRANSFORMERS_HOME" \
 && apt-get purge -y --autoremove build-essential \
 && apt-get clean && rm -rf /var/lib/apt/lists/* /root/.cache /tmp/* \
 && rm -rf /usr/local/lib/python3.12/site-packages/pip \
      /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
      /usr/local/lib/python3.12/ensurepip/_bundled/*.whl \
      /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12 \
 && find /usr/local/lib/python3.12 -name '*.pyc' -delete \
 && find /usr/local/lib/python3.12 -name '__pycache__' -type d -prune -exec rm -rf {} +

RUN --mount=type=bind,source=install-debian-security-updates.sh,target=/install-debian-security-updates.sh \
    sh /install-debian-security-updates.sh \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

USER sre


# --- Local diagnostic target ---
FROM core AS debug

ENV LOG_LEVEL=DEBUG PYTHONFAULTHANDLER=1


# --- Default final stage ---
FROM core AS runtime
