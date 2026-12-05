FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

RUN apk add --no-cache bash \
    && adduser -D -u 10001 agent \
    && mkdir -p /workspace /input \
    && chown agent:agent /workspace

COPY components.csv /input/components.csv

WORKDIR /workspace
