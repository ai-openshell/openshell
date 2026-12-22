# GCS Nix cache

Release Dev's E2E jobs read from GCS on `main`. On a push, each job
publishes the runner and environment returned by its Nix build, including
their runtime dependencies. Adding an environment to the E2E matrix requires
no separate cache configuration. Manual runs only read.

On eligible pushes, manual dispatches and merge groups, give the job
`contents: read` and `id-token: write`, then enable the reader:

```yaml
- uses: ./.github/actions/setup-nix
  with:
    gcs-cache: true
    gcs-public-key: ${{ vars.NIX_GCS_CACHE_PUBLIC_KEY }}
- run: nix build --no-link .#openshell-test-runner
```

The runner stops the proxy at job exit. Shell preparation and subsequent
steps inherit the extra Nix settings. Leave this off for pull request events:
Google federation excludes them.

Before merging, protect the `nix-cache-publish` GitHub environment with a
deployment branch rule allowing only `main` (no tags). Generate a dedicated
Nix signing key outside the checkout. Store the private key as the environment
secret `NIX_GCS_CACHE_SIGNING_KEY` and its full `nix key convert-secret-to-public`
output as the repository variable `NIX_GCS_CACHE_PUBLIC_KEY`. Set the variable
last: it enables GCS in Release Dev. Confirm Actions allows `google-github-actions/auth`
and `id-token: write` for Google Workload Identity Federation.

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
