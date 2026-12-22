# Rust Cache: GCS pilot

From the repository root in a job with reader credentials and `PUBLIC_KEY`,
prefix any command with `bash .github/actions/setup-nix/gcs.sh read`:

```shell
bash .github/actions/setup-nix/gcs.sh read nix develop -c cargo test
```

The proxy runs until the command exits. Child processes inherit the extra
Nix settings. Only the protected writer job should use `publish INSTALLABLE...`.

Before merging, protect the `nix-cache-publish` GitHub environment with a
deployment branch rule allowing only `main` (no tags). Generate a dedicated
Nix signing key outside the checkout. Store the private key as the environment
secret `NIX_CACHE_SIGNING_KEY` and its full `nix key convert-secret-to-public`
output as the repository variable `NIX_CACHE_PUBLIC_KEY`. Set the variable
last: it enables both jobs. Confirm Actions allows `google-github-actions/auth`
and `id-token: write` for Google Workload Identity Federation.

The bucket must already contain `nix-cache-info`. If an archive
expires before its `.narinfo`, readers can fall back. `nix copy` may skip
that path until the metadata expires and a later push republishes it.

On the first main push, look for `copying path ...-openshell-test-runner`
to loopback in `publish-nix`. Check the corresponding `<store-hash>.narinfo`
in `nv-openshelldev-20260515213431-nix-cache` for the expected `Sig:` and
confirm its `URL:` object exists. In `read-nix`, look for the same path
copied **from** `http://127.0.0.1:18081`. A green build alone can mean
fallback after 30-day expiry. Dispatch Rust Cache on main to repeat just
the read side of the pilot. Keep the Restic proxy on reader IAM: it also
accepts mutations.
