// SPDX-License-Identifier: Apache-2.0

//! Node control protocol (`openshell.sandboxd.v1`) and mTLS transport.

#[allow(clippy::all, clippy::pedantic, clippy::nursery, unused_qualifications)]
pub mod sandboxd {
    pub mod v1 {
        tonic::include_proto!("openshell.sandboxd.v1");
    }
}

pub use sandboxd::v1::*;

pub mod tls_reload;
pub mod transport;
