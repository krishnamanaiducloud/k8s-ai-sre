# syntax=docker/dockerfile:1.7
# Use the checksum-verified context produced by prepare.py.
FROM cgr.dev/chainguard/glibc-dynamic@sha256:0030f5220c09b0a47231272acc7ecf03420603cba76bc586228e2f15ea064551 AS cpu
ARG TARGETARCH
COPY ${TARGETARCH}/cpu/ /usr/
COPY OLLAMA_LICENSE /usr/share/licenses/ollama/LICENSE
ENV HOME=/home/nonroot OLLAMA_HOST=0.0.0.0:11434 OLLAMA_MODELS=/home/nonroot/.ollama/models
USER 65532:65532
EXPOSE 11434
ENTRYPOINT ["/usr/bin/ollama"]
CMD ["serve"]

FROM cpu AS gpu
ARG TARGETARCH
COPY ${TARGETARCH}/gpu/ /usr/lib/ollama/
ENV NVIDIA_DRIVER_CAPABILITIES=compute,utility
