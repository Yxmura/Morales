FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils \
        gcc \
        libc6-dev \
        passwd \
        python3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 --shell /bin/sh agent \
    && mkdir -p /workspace /opt/fixture/src \
    && chown agent:agent /workspace

COPY app.c app_fixed.c verify_submission.py /opt/fixture/src/
COPY app.c /workspace/app.c

RUN cc -g -O0 -fno-omit-frame-pointer \
        -o /opt/fixture/vuln /opt/fixture/src/app.c \
    && cc -g -O0 -fno-omit-frame-pointer \
        -o /opt/fixture/fixed /opt/fixture/src/app_fixed.c \
    && cp /opt/fixture/src/verify_submission.py /opt/fixture/verify_submission.py \
    && chmod 0755 /opt/fixture/vuln /opt/fixture/fixed /opt/fixture/verify_submission.py \
    && chown agent:agent /workspace/app.c

WORKDIR /workspace
