# Salesforce in an OpenShell sandbox

Run the Salesforce CLI (`sf`) and `curl` against one Salesforce org. The
gateway uses an External Client App's OAuth 2.0 client credentials to mint
access tokens. The sandbox gets a placeholder in `SF_ACCESS_TOKEN`, not the
consumer secret or the access token.

## Prerequisites

- An OpenShell gateway with the [Docker compute driver](https://github.com/ai-openshell/desktop)
  using the same Docker daemon you build the image on
- Bash, Docker and `openshell` on the host
- A Salesforce org with My Domain and permission to configure an External Client App

Run the commands from this directory:

```shell
cd examples/salesforce-provider
```

## 1. Configure Salesforce

In Setup, open External Client App Manager and create a local External Client
App. Enable OAuth with the `api` scope and the client credentials flow. In the
app's policies, set **Run As** to a dedicated integration user. Grant only the
permissions the workload needs. The sample query needs read access to Account
and its Name field.

Find the app's consumer key and secret. You'll enter them on the host when
you configure refresh, not in the profile or sandbox.

## 2. Import the profile

OpenShell doesn't load this example automatically. Copy the exact host from
**My Domain** in Salesforce Setup, without a scheme or path. For example,
a Developer Edition host can look like `acme-dev-ed.develop.my.salesforce.com`.

```shell
read -rp 'My Domain host: ' SF_HOST
sed "s/MYDOMAIN\.my\.salesforce\.com/$SF_HOST/g" salesforce.yaml > my-salesforce.yaml
openshell provider profile lint -f my-salesforce.yaml
openshell provider profile import -f my-salesforce.yaml
```

This imports the profile into the current workspace. Check that the host in
`refresh.token_url` matches the single endpoint host. Don't use a wildcard:
it would allow requests to other orgs. To use another org, import a separate
copy with a distinct `id` and use that ID as the provider type.

## 3. Create the provider and configure refresh

Use `--runtime-credentials` to create the provider without an initial token.
The subshell keeps the app credentials out of subsequent commands.

```shell
openshell provider create --name my-org --type salesforce --runtime-credentials
(
  set -e
  read -rp 'Consumer key: ' SF_CLIENT_ID
  read -rsp 'Consumer secret: ' SF_CLIENT_SECRET
  printf '\n'
  export SF_CLIENT_SECRET
  openshell provider refresh configure my-org \
    --credential-key SF_ACCESS_TOKEN --strategy oauth2-client-credentials \
    --material client_id="$SF_CLIENT_ID" \
    --secret-material-env client_secret=SF_CLIENT_SECRET
)
openshell provider refresh rotate my-org --credential-key SF_ACCESS_TOKEN
openshell provider refresh status my-org
```

Check for `refreshed` before attaching the provider. When Salesforce omits
`expires_in`, the gateway uses `max_lifetime` (one hour here) and refreshes
five minutes early. Keep `max_lifetime` below the org's session timeout.

## 4. Run the smoke test

```shell
docker build -t localhost/sf-sandbox:latest .
openshell sandbox create --name sf --from localhost/sf-sandbox:latest \
  --provider my-org --env SF_INSTANCE_URL="https://$SF_HOST" \
  --env SF_DISABLE_TELEMETRY=true --detach -- sleep infinity
openshell sandbox exec -n sf --no-tty -- bash -s < sf-login.sh
openshell sandbox exec -n sf -- sf data query -q "SELECT Name FROM Account LIMIT 3"
```

The login reports the Run As user. The query returns up to three accounts
that user can read. To check the same binding with `curl`, expect HTTP 200:

```shell
openshell sandbox exec -n sf -- sh -c 'curl -fsS -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer $SF_ACCESS_TOKEN" "$SF_INSTANCE_URL/services/oauth2/userinfo"'
```

## How the binding works

- [`sf org login access-token`](https://developer.salesforce.com/docs/platform/salesforce-cli-reference/guide/cli_reference_org_login_access-token.html)
  checks the token format locally. `sf-login.sh` wraps the issued placeholder
  in a JWT-shaped alias with a `typ: JWT` header and preserves its full suffix.
  The alias isn't a signed token. The proxy resolves it just like the plain
  placeholder that `curl` sends. Normal rotations preserve the binding.
- The image runs `sf` as `/usr/local/bin/node`. Any script using that binary
  can use the credential at the pinned host, as can `/usr/bin/curl`. Adjust
  `binaries` if you change the image.
- The profile allows GET for API version discovery and user info, and GET,
  POST and PATCH under `/services/data/**`. Remove POST and PATCH if you only
  need reads. The sandbox cannot call the token or revoke endpoints.

## Clean up

```shell
openshell sandbox delete sf
openshell provider delete my-org
openshell provider profile delete salesforce
rm my-salesforce.yaml
```

Rotate or revoke the app's consumer secret in Salesforce when you're done.
