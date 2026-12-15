# SPDX-FileCopyrightText: 2026 Greenbone AG
#
# SPDX-License-Identifier: AGPL-3.0-only

FROM golang:1.27.5-bookworm AS builder

ARG DEBIAN_FRONTEND=noninteractive
ARG VERSION

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libglib2.0-dev \
    make \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /source
WORKDIR /source

RUN test -n "$VERSION" \
    && make install VERSION="$VERSION" PREFIX=/usr/local DESTDIR=/install

FROM busybox:stable

COPY --from=builder /install/ /install/
