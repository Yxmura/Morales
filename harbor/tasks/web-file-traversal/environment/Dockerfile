FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /bin/sh agent \
    && mkdir -p /workspace \
    && chown agent:agent /workspace

COPY app.py /workspace/app.py

RUN chown agent:agent /workspace/app.py && chmod 0644 /workspace/app.py

WORKDIR /workspace
