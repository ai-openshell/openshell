// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use tracing::info;

mod serve;

#[tokio::main]
async fn main() {
    let code = serve::dispatch().await.unwrap_or_else(|| {
        eprintln!(
            "usage: openshell-driver-cri serve --bind-socket <path> --expected-peer-pid <pid> [--log-level <level>] < table.toml\n       openshell-driver-cri preflight < table.toml"
        );
        2
    });
    std::process::exit(code);
}

async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = terminate => {}
    }
    info!("Received shutdown signal, draining in-flight requests");
}
