# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build the Rust Envoy dynamic module and package it into Envoy v1.40.0.
FROM rust:1.95-bookworm AS builder
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends \
    clang \
    libclang-dev \
    cmake \
    g++ \
    pkg-config \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release -p openshell-envoy-proxy --lib \
    && cp /src/target/release/libopenshell_envoy_proxy.so /tmp/libopenshell_envoy_proxy.so

FROM envoyproxy/envoy:v1.40.0@sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de
COPY --from=builder /tmp/libopenshell_envoy_proxy.so /usr/local/lib/libopenshell_envoy_proxy.so
COPY crates/openshell-envoy-proxy/envoy.yaml /etc/envoy/envoy.yaml
ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib
CMD ["-c", "/etc/envoy/envoy.yaml"]
