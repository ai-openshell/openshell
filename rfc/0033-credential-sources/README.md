---
authors:
  - "@shakreiner"
state: review
links:
  - https://github.com/ai-openshell/openshell/issues/6404
  - https://github.com/ai-openshell/openshell/pull/6710
  - https://github.com/ai-openshell/openshell/issues/5881
  - https://github.com/ai-openshell/openshell/issues/6075
  - https://github.com/ai-openshell/openshell/issues/6125
  - https://github.com/ai-openshell/openshell/pull/5139
---

# RFC 0033 - Credential Sources

## Summary

This RFC adds **credential sources**: places outside OpenShell that the gateway
reads secrets from, such as a secrets manager. A source is declared beside the
credential driver that stores OpenShell's own secrets, and it is read-only. A
provider credential can then be a **sourced credential**, which names a source
and a key in it instead of holding a value. The gateway reads the current value
when it delivers credentials to a sandbox's supervisor. It never writes to a
source or deletes from one.

The secret stays where it lives, owned and rotated by the team that runs the
secrets manager. Each kind of source is served by a **source driver**, which
plugs in the way a credential driver does, in-tree or as a separate process on
a Unix domain socket, so any secrets manager can take part without gateway
changes.

## Motivation

In most enterprises, API keys and service passwords already live in a secrets
manager. A separate team creates them, rotates them, and decides who may read
them. Those secrets exist before OpenShell is installed and are usually shared
with other systems.

OpenShell cannot use them in place. A credential driver is a storage backend
that OpenShell owns: every provider credential arrives as a value and is
written to a location the driver chooses
([`proto/credential_driver.proto`](../../proto/credential_driver.proto)). There
is no way to point a provider at a secret that exists outside OpenShell. To use
one, an operator copies its value into OpenShell. The copy goes stale at the
next rotation, and the team that owns the secret loses sight of where the
value went.

Pointing the existing driver at a secrets manager does not help either. The
gateway allows one credential driver, and it stores its own secrets there too:
sandbox SSH host keys, supervisor launch material, refresh material, and minted
tokens. A team that is granted read access to a subtree of the enterprise
secrets manager cannot make it the gateway's storage. In storage-only use, an
external driver also adds little over the built-in encrypted database, because
OpenShell is still a second owner of a copy.

The request keeps coming back.
[#5881](https://github.com/ai-openshell/openshell/issues/5881),
[#6075](https://github.com/ai-openshell/openshell/issues/6075), and
[#6125](https://github.com/ai-openshell/openshell/issues/6125) ask for read-only
references to existing Vault paths.
[RFC 0023](https://github.com/ai-openshell/openshell/pull/5139) lists read-only
resolution of secrets OpenShell does not own as an open question that needs its
own design review, and [RFC 0024](../0024-workspace-secrets/README.md) defers to
it. Earlier requests for 1Password
([#3858](https://github.com/ai-openshell/openshell/issues/3858)) and Kubernetes
Secret sources
([#1882](https://github.com/ai-openshell/openshell/issues/1882)) closed without
a decision.

Enterprises already have a secrets lifecycle that another team runs: creating,
rotating, controlling access, and auditing. OpenShell should plug into it as a
reader, not keep a second copy.

## Non-goals

- Changing how OpenShell stores its own secrets. The single credential driver
  and what it holds stay as they are.
- Managing secrets in the external source. A source driver only reads;
  it never creates, rotates, or deletes.
- Letting supervisors or sandboxes reach a source. Only the gateway
  resolves.
- Per-secret access policy inside OpenShell. That stays in the secrets manager.

## Proposal

### What a credential source is

A credential source is a place outside OpenShell that the gateway reads
existing secrets from, such as a secrets manager. The gateway owner declares
each source by name in gateway configuration, with limits on who may use it and
what may be read.

Each kind of source is served by a **source driver**. When the gateway needs a
secret, it asks the driver for the current value of a named secret. The driver
authenticates to the source, reads the secret, and returns the value
with a version marker, which changes whenever the secret changes. The driver
does nothing else: it cannot create, change, or delete a secret, and it keeps
no values of its own.

A source driver runs where a credential driver runs: built into the gateway, or
as a separate process reached over a Unix domain socket, which the gateway can
start itself. Each secrets manager or other backend gets its own source driver,
built against the same contract.

Two more terms are used throughout. A **key** is the name or path of a secret
inside the source, such as `data/agents/team-a/corp-api/token`. A
**sourced credential** is a credential on a provider whose value lives in a
source. The provider records only the name of the source and the key of the
secret, never the value.

A source driver works beside the credential driver. It does not replace it.

| | Credential driver (today) | Source driver (new) |
|---|---|---|
| Holds | Secrets OpenShell owns: gateway-internal secrets and credentials supplied by value | Nothing. It reads secrets another team owns |
| Backend access | Read, write, delete | Read |
| Per gateway | Exactly one. The encrypted database by default | Zero or more |
| Implementations | Encrypted database, Kubernetes Secrets, Vault-compatible KV | One per secrets manager or other backend |
| Failure blocks | Sandbox create and start | Only credentials that use that source |

A gateway that uses sources still has its storage backend, and the default
encrypted database is enough. The two are independent choices. A gateway can
store its own secrets through the Vault driver and read sourced credentials
from another secrets manager.

This RFC does not add a new extension point. A source driver implements the
existing `CredentialDriver` service, uses the same configuration layout, is
started and reached the same way, and negotiates through the same protocol
metadata. What is new is that the gateway can load a driver in a second,
read-only role. [Alternatives](#use-credential-storage) explains why the
storage role is not widened to cover this.

This keeps the one-store rule in RFC 0023 intact. That rule is about secrets
OpenShell owns. A sourced secret is not OpenShell's, and the gateway keeps no
copy of it.

### Authenticating to a credential source

How a source driver authenticates is its own configuration, as it is for the
Vault driver today. It uses the gateway's own workload identity:

- **Kubernetes.** The driver reads a projected ServiceAccount token from the
  gateway pod and exchanges it with the source for a short-lived
  token. The Helm chart mounts a projected token with a dedicated
  audience when a driver asks for one, so the token cannot be replayed against
  the Kubernetes API.
- **SPIFFE.** Where the gateway already has a Workload API socket for provider
  token grants, a driver can present the gateway's JWT-SVID instead.
- **Token file.** For local gateways and development.

Bootstrap is a one-time setup:

1. The secrets manager administrator registers the cluster's token issuer and
   defines an identity that matches the gateway's ServiceAccount.
2. The administrator grants that identity read on the secrets the gateway may
   use.
3. The gateway owner declares the source and lists the same secrets for each
   workspace that may use them.
4. On startup the gateway starts the source driver and negotiates capabilities.
   The driver authenticates on first use.

No secret zero is handed over. Integrations like this often start with one
powerful, long-lived credential for the source, which then needs
protecting itself. Here the trust root is the platform's identity issuer, and
the token a driver presents is short-lived, bound to the pod, and issued for
one audience. The token-file method is the exception, and it is meant for local
gateways and development.

A source driver that fails to start or authenticate does not block the gateway.
The credentials of its source are withheld, and `openshell gateway info`
reports each source and its state.

A later option is to authenticate on a sandbox's behalf. The gateway can
already obtain a stable SPIFFE identity for each sandbox. A source driver could
present it, so the secrets manager would authorize and audit each read against
the sandbox, not the gateway. This is not proposed here.

### Scoping which secrets can be referenced

Today a user cannot choose where a secret is read from. OpenShell picks the
location itself, so each workspace only reaches its own secrets. A sourced
credential lets the user name the secret, so OpenShell needs rules for which
secrets each workspace may name.

No single control answers it. Access is limited in layers, each owned by a
different party:

| Layer | Owner | Limits |
|---|---|---|
| Secrets manager policy | Secrets manager administrator | What the gateway's identity can read at all. This is the authoritative boundary, and reads appear in the secrets manager's audit log |
| `workspaces` | Gateway owner | Which workspaces may use the source, and which secrets each may name |
| Workspace admin with `provider:write` | Workspace | Who may bind a sourced credential |

`workspaces` is a setting on the source, shown under
[Declaring a source](#declaring-a-source). The gateway checks it twice: when a
provider is created or updated, to report mistakes early, and every time it
reads a secret for a sandbox.

What this means for a workspace admin, who creates the providers:

- A sourced credential is read-only and not exclusive. Any number of providers
  can name the same key, and naming a key takes nothing from anyone else.
  Nobody can claim, overwrite, or shadow a secret, which is the squatting risk
  that derived paths guard against for stored credentials.
- A workspace admin can name only keys the gateway owner listed for that
  workspace.
- A workspace admin learns nothing about keys outside those limits. The
  gateway rejects such a request with the same error whether or not the key
  exists, and the request never reaches the source. Inside the limits,
  a failed create does show that a key is missing. That is accepted, because
  the workspace is entitled to those keys.
- No API returns the secret's value to a workspace admin.

A workspace admin chooses where a sourced credential is sent, through the
provider's profile, so a workspace should be given only secrets its admins are
trusted to handle.

Any rule for which secrets a workspace may name is a trade-off between effort
and strictness. This RFC lets the gateway owner list, per workspace, the key
prefixes it may name, down to the full key of a single secret, with
`{workspace}` as a shortcut for giving each workspace its own subtree. This is
configuration only. A stricter approach is compared under
[Alternatives](#other-ways-to-scope-what-can-be-named): a separate identity per
workspace or sandbox, so the secrets manager enforces the limit itself. It
could be added later.

A source driver authenticates with one identity, so the secrets manager cannot
tell workspaces apart on a shared gateway. The `workspaces` map gives that
separation inside OpenShell. A deployment with one gateway per tenant can use a
single `"*"` entry, because the gateway identity is already the tenant
boundary.

Authenticating on a sandbox's behalf, described above as a later option, would
move this boundary into the secrets manager.

### Runtime operation

The gateway resolves a sourced credential where it resolves stored ones: when
it builds a sandbox's provider environment. The value is held in memory by the
gateway during the build and by the supervisor that uses it.

Today a running sandbox gets fresh credentials only when OpenShell's own record
of a provider changes. The gateway tracks this with a fingerprint of those
records, the provider environment revision. A secret that changes in the
external source does not change the records, so it would go unnoticed. This RFC
makes the gateway include each sourced credential's version marker in that
fingerprint. The marker comes from the source driver, through a new field
described under [Driver contract](#driver-contract). Secret values are never
hashed.

To notice a rotation, the gateway asks each source driver for versions only,
once per `refresh_interval_secs`, a setting on the source. It asks only about
the sourced credentials of providers attached to a live sandbox, and requests
are batched per source. When a version changes, the gateway delivers the new
value to the sandboxes that use that credential, the same way it delivers any
provider change today.

```mermaid
sequenceDiagram
    participant Admin as Source administrator
    participant SM as External source
    participant SRC as Source driver
    participant GW as Gateway
    participant SUP as Supervisor
    Admin->>SM: rotate a secret
    GW->>SRC: versions of secrets in use?
    SRC->>SM: read version
    SRC-->>GW: version 8 (was 7)
    GW->>SRC: read the secret
    SRC->>SM: read value
    SRC-->>GW: value, version 8
    GW-->>SUP: deliver new value
```

Failures are handled per source, not per sandbox:

| Source driver answer | Gateway behavior |
|---|---|
| `NOT_FOUND` or `PERMISSION_DENIED` | Stop supplying the credential at once. The provider's status shows which source and key failed. |
| `UNAVAILABLE` or timeout | Keep serving the last delivered value for up to `max_stale_secs`, a setting on the source, then withhold. |
| Any error on first resolve | Withhold. No empty or placeholder value is injected. |

A failed lookup withholds the credentials of providers that use that source.
Providers that do not use it are unaffected. Today one failed resolve fails the
whole snapshot, so this is a change to how the build treats errors.

### Using a source

#### Declaring a source

The gateway owner declares sources in gateway configuration, where credential
drivers are configured today:

```toml
[openshell.gateway]
# Storage is unchanged. Omit credential_drivers for the encrypted database.
credential_sources = ["team-secrets"]

[openshell.credential_sources.team-secrets]
transport = "uds"
socket_path = "/run/openshell/credential-sources/team-secrets.sock"
command = "/usr/libexec/openshell/credential-source-example"
args = ["--address", "https://secrets.example.com"]
refresh_interval_secs = 60
max_stale_secs = 900

# Which workspaces may use the source, and which secrets each may name.
[openshell.credential_sources.team-secrets.workspaces]
team-a = ["data/agents/team-a/", "data/shared/"]
team-b = ["data/agents/team-b/"]
```

`transport`, `socket_path`, `command`, and `args` behave as they do for
credential drivers: the gateway can start the process and connects over the
socket. A source driver built into the gateway omits them and takes its backend
settings as keys in the table. A source name must not match a credential driver
name. The remaining settings are owned by the gateway:

- `workspaces` maps a workspace to the secrets it may name, as a list of key
  prefixes matched on whole path segments. An entry can also be the full key of
  a single secret. A workspace with no entry cannot use the source. An entry
  named `"*"` applies to every workspace without its own entry and may use
  `{workspace}`, so each workspace gets a subtree by convention, for example
  `"*" = ["data/agents/{workspace}/"]`.
- `refresh_interval_secs` and `max_stale_secs` control rotation and outage
  behavior, described above.

A change to a source takes effect on gateway restart, like credential drivers.

#### Sourced credentials on a provider

`Provider` gains a user-settable map beside `credentials`:

```protobuf
message Provider {
  // ...existing fields...
  // Credentials whose values live in a credential source, keyed by
  // credential/env var name. A name appears here or in `credentials`, not both.
  map<string, SourcedCredential> sourced_credentials = 8;
}

message SourcedCredential {
  // Name of a credential source declared in gateway configuration.
  string source = 1;
  // Name or path of the secret within the source. The source driver
  // interprets it; the gateway checks it against what the provider's
  // workspace may name.
  string key = 2;
}
```

```shell
openshell provider create --name corp-api --type corp-api \
  --sourced-credential API_TOKEN=team-secrets:data/agents/team-a/corp-api/token

openshell provider get corp-api
# shows the source and key for API_TOKEN, never a value
```

On create and update the gateway checks that:

- The source exists and has an entry for the provider's workspace.
- The key falls under the prefixes listed for that workspace.
- The credential name is used once: it is not given both a value and a source
  in the same request, and it is not a credential that OpenShell refreshes
  itself.
- The source driver can resolve the key. A missing or unreadable secret fails
  the request with an error that names the source and key.

A sourced credential satisfies a profile's requirement for that credential, the
same as a stored one.

No operation removes anything from the source. Pointing a credential
at a different key, switching it to a stored value, a create or update that
fails part-way, and deleting the provider change only the provider record. The
code paths that delete replaced or staged handles today skip handles that
belong to a source.

Creating, changing, and removing a sourced credential is audited like any
provider change, naming the source and key but never the value.

`GetProviderCredentials` does not return sourced values. A request that names a
sourced credential fails. A sourced value is delivered to the supervisors of
attached sandboxes and nowhere else.

#### Workspace secrets

[RFC 0024](../0024-workspace-secrets/README.md) added workspace secrets: named
secrets that many providers in a workspace can share, such as one OAuth client
secret used to refresh every user's token. They ship today behind
`enable_workspace_secrets`. A workspace secret can take its value from a source
the same way a provider credential can, through a `source` field on
`CreateSecretRequest` set in place of `value`:

```shell
openshell secret create acme-oauth-client \
  --source team-secrets:data/shared/acme-oauth-client-secret \
  --allowed-endpoint https://login.example.com/oauth2/token
```

The rest of RFC 0024 applies unchanged: bindings by ID, the delete guard, and
the endpoint check at mint time. `RevealSecret` refuses a sourced secret, and
deleting one never touches the source.

### Driver contract

A source driver speaks the existing `CredentialDriver` service. It advertises a
new capability, `openshell.credentials.source`, and implements
`GetCapabilities` and `ResolveCredentials` only. The gateway never calls
`StoreCredential` or `DeleteCredential` on a source driver, and a source driver
leaves both unimplemented, so a stray call fails instead of writing.

The gateway and the source driver negotiate the way credential drivers already
do, and the source itself takes no part in it. The gateway requires the new
capability, so a storage driver listed as a source by mistake fails startup.

Two additions carry rotation:

```protobuf
message ResolveCredentialsRequest {
  repeated ResolveCredentialRequest credentials = 1;
  // Return versions without values.
  bool versions_only = 2;
}

message ResolvedCredential {
  // ...existing fields...
  // The source's own version of the secret. Opaque to the gateway, and
  // required from a source driver.
  string version = 104;
  // How long the gateway may rely on this result before asking again.
  google.protobuf.Duration cache_ttl = 105;
}
```

`version` and `cache_ttl` match the fields RFC 0023 proposes for
`ResolveSecrets`, so a source driver can move to `CredentialStore` later
without a second redesign.

The contract assumes little about a source. A key is an opaque string that the
source driver interprets; the gateway only matches it against the workspace's
prefixes by path segment. A source must keep a version for each secret; sources
that do not are out of scope for now.

## Implementation plan

The work is four phases. The feature is off until a gateway declares a source,
so nothing changes for existing deployments and no data is migrated. Stored
credentials keep working beside sourced ones, and a credential can be switched
from stored to sourced, or back, with an ordinary provider update.

1. **Source driver role and contract.** Parse `credential_sources`, add the
   `openshell.credentials.source` capability and the two contract fields, and
   keep source drivers out of storage-owner selection. Add a test-only static
   source driver beside the existing test driver, and contract tests in
   `openshell-credential-issuer` that any source driver can run. Document the
   configuration in `docs/how-it-works/gateways/configuration.mdx` and the
   contract in `docs/extensibility/drivers.mdx`.
2. **Sourced provider credentials.** Add `sourced_credentials`, validation, the
   `workspaces` check, the lifecycle guards that skip source handles, the
   export exclusion, the CLI flag, and the activation gate. Store each sourced
   credential as an internal handle whose driver is the source name and whose
   handle is the key, so the stored provider record keeps its shape and reads
   reuse the existing per-driver dispatch. `credential_handles` stays internal
   and is still rejected as input. Test that no update, failed create, or
   delete reaches the source driver with a store or delete call; that
   out-of-scope keys and workspaces are rejected at create and at read time;
   that export refuses sourced credentials; and that a membership set with an
   older replica refuses sourced credentials. Document the flag in the provider
   pages, with matching changes in the Go and Python SDK repositories.
3. **Rotation and failure handling.** Add versions to the provider environment
   revision, the version poll, `max_stale_secs`, per-source failure isolation,
   and readiness reporting. When a version changes, call the existing
   `config_delivery::publish_provider`, which updates supervisors in both of
   OpenShell's delivery modes. Test a rotation reaching a running sandbox, a
   revoked secret being withheld, an outage shorter and longer than
   `max_stale_secs`, and a failing source leaving other providers untouched.
   Update the `debug-openshell-cluster` skill.
4. **First source driver.** Build a first real source driver against the
   contract, and run it against the contract tests and end to end. The contract
   is treated as stable once it passes.

Sourced credentials are accepted only once every running gateway replica
supports them, following the activation pattern RFC 0024 uses. Before rolling
back to an older version, the operator switches sourced credentials to stored
values or deletes them.

## Risks

- **A new availability dependency.** A source outage withholds sourced
  credentials after `max_stale_secs`. Mitigation: failures are isolated per
  source, the last value is served during a short outage, and stored
  credentials are unaffected. Remaining: a long outage stops every sandbox that
  depends on the source.
- **A workspace admin controls the destination.** Whoever creates a provider
  picks its profile, and so the endpoints a sourced value is sent to.
  Mitigation: the gateway owner lists which secrets each workspace may name.
  Remaining: a workspace admin can obtain the value of any secret their
  workspace may name.
- **The gateway's identity is broad.** Anyone who can run as the gateway can
  read everything that identity was granted, and on a shared gateway the
  secrets manager sees one identity for every workspace. Mitigation: grant a
  narrow subtree, use short-lived tokens bound to the pod and one audience,
  keep access read-only, and check the `workspaces` map at build time.
  Remaining: the gateway is already trusted with every secret it stores, and a
  source extends that trust to everything it was granted in the source, whether
  or not a provider uses it. A mistake in the scoping configuration can expose
  one workspace's secrets to another, which cannot happen with stored
  credentials.
- **Rotation lag and read load.** A rotated or revoked secret is picked up
  within one poll interval, and each poll is a request to the source.
  Mitigation: polls ask for versions only, are batched, and cover only
  credentials in use. Remaining: a revoked secret stays usable in running
  sandboxes for up to one interval.

## Alternatives

### Do nothing

Operators keep copying values into OpenShell, by hand or with an updater that
pushes them through `UpdateProvider`. There is then a second copy that goes
stale at each rotation, and the updater needs admin credentials for the gateway
API. Deployments where the consuming team has read access only cannot use an
external secrets manager at all. Enterprises may pass on OpenShell because it
does not fit the secrets lifecycle they already run.

### Use credential storage

Give the credential driver a read-only mode (#6075), or pass a path where a
value is expected. It is the smallest change on paper, but it cannot work with
a backend that grants read access only, and it mixes two kinds of secret in one
role:

- The one storage driver also holds the gateway's own secrets, so it must be
  writable.
- Storage assumes OpenShell owns the lifecycle. Every overwrite and delete path
  would need an exception.
- Storage keeps workspaces apart by choosing every location itself. A location
  the user chose needs different checks.

A separate role makes "never write, never delete" a property of the registry.
Source drivers still reuse the driver protocol, transport, and launch code.

### Build a resolver for one backend into the gateway

Issue #6125 separates references from storage, which this RFC keeps, but for
Vault only and inside the gateway. Each further secrets manager would need
gateway changes and a place in the gateway's release. A contract lets a backend
ship on its own schedule.

### External Secrets Operator and Kubernetes Secrets

External Secrets Operator can sync a secret from many secrets managers into a
Kubernetes Secret that OpenShell reads. It needs no code per backend, but it
leaves a copy in the cluster, picks up a rotation only after its sync interval,
and works only on Kubernetes. OpenShell would still need a way to read a Secret
it does not manage, which is a credential source. The two fit together: a
source driver for Kubernetes Secrets would serve teams that already run the
operator.

### Other ways to scope what can be named

The proposal scopes by key prefixes per workspace, where a prefix can also be
the full key of one secret. Two other models were considered:

| Model | Who decides | Why not now |
|---|---|---|
| Full address written by whoever creates the provider | Workspace admin | Rejected in the design review recorded in [#1931](https://github.com/ai-openshell/openshell/issues/1931): it moves backend addressing and policy into provider configuration |
| Identity per workspace or sandbox | Secrets manager administrator | Strongest, since the secrets manager enforces it. A source driver authenticates with one gateway identity today; this could follow once SPIFFE identities for sandboxes are more widely supported |

## Prior art

- **External Secrets Operator.** Its `SecretStore` holds connection and
  identity, and an `ExternalSecret` names keys in it. The split between who
  configures access and who references a secret is the one used here.
- **Secrets Store CSI Driver.** Providers for each secrets manager are separate
  processes that the driver calls over gRPC on a Unix domain socket, and they
  only read. A source driver has the same shape.
- **HashiCorp Boundary credential libraries.** An operator defines what can be
  fetched and consumers refer to it by name. That is the strict end of the
  addressing choice, which the per-workspace list of keys approximates.
- **RFC 0024, Workspace Secrets.** It supplies shared workspace-scoped
  secrets, ID-based bindings, and the activation pattern this RFC follows.
- **RFC 0023, Credential Issuer Service.** It supplies the one-store rule,
  versions and cache lifetimes on resolve, and the open question this RFC
  answers.

## Open questions

- Should a source driver be a capability of `CredentialDriver`, as proposed, or
  a separate contract? RFC 0023 asks the same question for `CredentialStore`. A
  separate contract would change the driver contract section and leave the
  provider API as proposed.
- What are the right defaults for `refresh_interval_secs` and `max_stale_secs`?
  Serving a stale value during an outage trades prompt revocation for
  availability, as in RFC 0023.
- Do sourced workspace secrets belong in this RFC or a follow-up?
- Which source drivers should live in the tree, and which outside it? A rule
  would help future driver authors. Storage drivers have no stated rule today,
  and [#5709](https://github.com/ai-openshell/openshell/issues/5709) proposes
  making the Vault driver an optional build feature.
