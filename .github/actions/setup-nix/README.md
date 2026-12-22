# GCS Nix cache

Release Dev's E2E jobs read from GCS on `main`. On a push, each job
publishes the runner and environment returned by its Nix build, including
their runtime dependencies. Adding an environment to the E2E matrix requires
no separate cache configuration. Manual runs only read.

`setup-nix` automatically starts a reader on pushes, manual dispatches and
merge groups in `ai-openshell/openshell`. Give the job and reusable workflow
callers `id-token: write` alongside their existing permissions. Shell preparation
and subsequent steps inherit the Nix settings. The runner stops the proxy at
job exit. Pull requests, scheduled jobs and jobs where reader setup fails
continue with the existing caches.

Google Workload Identity Federation checks the repository, main push, caller
and reusable workflow. The writer identity uploads to GCS. A separate signer
identity reads version 1 of `nix-cache-signing-key` from Secret Manager.
`gcs.sh` pins the corresponding public key. Keep the private key out of
GitHub and Terraform state. Rotate the pinned version and public key together.

The bucket must already contain `nix-cache-info`. If an archive
expires before its `.narinfo`, readers can fall back. `nix copy` may skip
that path until the metadata expires and a later push republishes it.

On the first main push, look for `copying path` to `http://127.0.0.1:18082`
in **Publish the E2E closures**. Check the corresponding `<store-hash>.narinfo`
in `nv-openshelldev-20260515213431-nix-cache` for the expected `Sig:` and
confirm its `URL:` object exists. On a later run, look for a path copied
**from** `http://127.0.0.1:18081`. A green build alone can mean a hit on
another cache or a local build. Keep the Restic proxy on reader IAM: it
also accepts mutations.
