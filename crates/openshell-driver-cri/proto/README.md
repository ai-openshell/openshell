# Vendored CRI API

`api.proto` is the Kubernetes Container Runtime Interface v1 definition,
copied unmodified from `pkg/apis/runtime/v1/api.proto` in
[k8s.io/cri-api](https://github.com/kubernetes/cri-api) at tag `v0.37.3`
(SHA-256 `2c7edecdbaf78654993892af3de3d5660da051f11db207c0b27638e30bdfa131`).
It keeps its upstream Apache-2.0 header.

To update it, replace the file with the same path from a newer release tag,
update the tag and checksum above, and run the crate tests.
