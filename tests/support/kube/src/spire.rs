// SPDX-License-Identifier: Apache-2.0

//! Gateway-owned SPIFFE identities against real SPIRE: the SPIRE fixture the
//! `k3s-spire` installers stage (`tests/tmachine/ansible/playbooks/k3s-spire.yaml`),
//! an RFC 8693 token service and protected target on the test host, a
//! provider whose bearer credential comes from that exchange, and the
//! registration entries that give a sandbox its identity.
//!
//! The fixture publishes:
//!
//! | Variable | Meaning |
//! |---|---|
//! | `OPENSHELL_TEST_SPIRE_NAMESPACE` | The namespace of the `spire` Helm release, whose agents serve the Broker API |
//! | `OPENSHELL_TEST_SPIRE_MIN_AGENTS` | How many nodes, at least, run a Broker agent |
//!
//! The gateway reaches the token service through a selectorless Service in
//! front of the node's address, since it accepts plain HTTP only for
//! in-cluster Service names. The environment has one node, which runs the
//! tests and their host servers.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use host_server_support::{HttpRecorder, Request, Response, TEST_HOST};
use k8s_openapi::api::core::v1::{ConfigMap, Node, Pod, Secret, Service, ServicePort};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointPort, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::Api;
use kube::api::{ApiResource, DeleteParams, DynamicObject, ListParams, PostParams};
use serde::Deserialize;
use testkit::sdk::raw::proto;
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until};

use crate::shared_supervisor::{COUNTER_MAIN, main_process, supervisor_pods, wait_until_attached};
use crate::{Cluster, KubeResultExt as _};

pub const SPIRE_NAMESPACE_ENV: &str = "OPENSHELL_TEST_SPIRE_NAMESPACE";
pub const SPIRE_MIN_AGENTS_ENV: &str = "OPENSHELL_TEST_SPIRE_MIN_AGENTS";
/// Matches `ci/values-spire-broker-stack.yaml`.
pub const TRUST_DOMAIN: &str = "openshell.local";
/// Matches `ci/values-supervisor-spiffe.yaml`.
pub const ID_PREFIX: &str = "spiffe://openshell.local/openshell";
/// The SPIRE agent Pods.
pub const AGENT_SELECTOR: &str = "app.kubernetes.io/name=agent,app.kubernetes.io/instance=spire";
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe";
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The provider credential holding the stored user token.
pub const SUBJECT_TOKEN: &str = "subject_token";
/// Label on the registration entries a test creates, with the test's run ID.
const ENTRY_LABEL: &str = "openshell.ai/e2e-spire-run";
const LAUNCH_SECRET_COMPONENT: &str = "openshell.ai/component=supervisor-bootstrap";
/// Bound on SPIRE propagating a new entry to its agents, and on a restarted
/// sandbox instance becoming ready.
pub const CALL_TIMEOUT: Duration = Duration::from_mins(2);

/// The SPIFFE ID the gateway acts as for `sandbox_id`.
pub fn spiffe_id(gateway_id: &str, sandbox_id: &str) -> String {
    format!("{ID_PREFIX}/gateway/{gateway_id}/sandbox/{sandbox_id}")
}

/// Stable registration parent shared by every eligible Broker agent.
pub fn broker_agent_parent_id() -> String {
    format!("spiffe://{TRUST_DOMAIN}/openshell/broker-agents")
}

/// Claims of a JWT, decoded for observation only.
pub fn claims(token: &str) -> serde_json::Value {
    let payload = token.split('.').nth(1).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// The SPIRE release the environment runs.
#[derive(Clone)]
pub struct Spire {
    namespace: String,
    min_agents: usize,
}

impl Spire {
    pub fn from_env() -> Result<Self> {
        let namespace = testkit::required_env(
            SPIRE_NAMESPACE_ENV,
            "the namespace of the SPIRE release serving the Broker API",
        )?;
        let min_agents = testkit::required_env(
            SPIRE_MIN_AGENTS_ENV,
            "how many nodes, at least, run a Broker agent",
        )?;
        let min_agents = min_agents
            .parse()
            .map_err(|error| Error::msg(format!("{SPIRE_MIN_AGENTS_ENV} {min_agents}: {error}")))?;
        Ok(Self {
            namespace,
            min_agents,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn min_agents(&self) -> usize {
        self.min_agents
    }

    /// The SPIRE Controller Manager's class: `<namespace>-<release>`.
    pub fn class_name(&self) -> String {
        format!("{}-spire", self.namespace)
    }

    /// The agent Pods that are running and not going away.
    pub async fn agents(&self, cluster: &Cluster) -> Result<Vec<Pod>> {
        Ok(cluster
            .api_in::<Pod>(&self.namespace)
            .list(&ListParams::default().labels(AGENT_SELECTOR))
            .await
            .kube_context("list SPIRE agent Pods")?
            .items
            .into_iter()
            .filter(|pod| pod.metadata.deletion_timestamp.is_none() && ready(pod))
            .collect())
    }

    /// Delete agent `previous` and wait for the DaemonSet's replacement on
    /// the same node to become ready.
    pub async fn replace_agent(&self, cluster: &Cluster, previous: &Pod) -> Result<Pod> {
        let name = previous.metadata.name.clone().unwrap_or_default();
        let node = previous
            .spec
            .as_ref()
            .and_then(|spec| spec.node_name.clone())
            .ok_or_else(|| Error::msg(format!("SPIRE agent {name} has no node")))?;
        cluster
            .api_in::<Pod>(&self.namespace)
            .delete(&name, &DeleteParams::default())
            .await
            .kube_context(format!("delete SPIRE agent {name}"))?;
        poll_until(
            &format!("a SPIRE agent to replace {name} on {node}"),
            Duration::from_mins(3),
            Duration::from_secs(2),
            async || {
                let replacement = self.agents(cluster).await?.into_iter().find(|pod| {
                    pod.metadata.name.as_deref() != Some(name.as_str())
                        && pod.spec.as_ref().and_then(|spec| spec.node_name.as_deref())
                            == Some(node.as_str())
                });
                Ok(match replacement {
                    Some(pod) => Poll::Ready(pod),
                    None => Poll::Pending("no ready replacement yet".into()),
                })
            },
        )
        .await
    }
}

/// The node `pod` runs on.
pub fn node_of(pod: &Pod) -> &str {
    pod.spec
        .as_ref()
        .and_then(|spec| spec.node_name.as_deref())
        .unwrap_or_default()
}

fn ready(pod: &Pod) -> bool {
    pod.status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .into_iter()
        .flatten()
        .any(|condition| condition.type_ == "Ready" && condition.status == "True")
}

/// One exchange the token service answered.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// Subject of the client assertion.
    pub assertion_subject: String,
    /// `audience` parameter of the request.
    pub audience: String,
    /// Whether the subject token was the stored user token (the gateway's
    /// intermediate exchange) rather than an intermediate token.
    pub intermediate: bool,
}

#[derive(Default)]
struct TokenState {
    exchanges: Vec<Exchange>,
    /// Intermediate token -> the SPIFFE ID it was issued for.
    intermediates: HashMap<String, String>,
}

/// RFC 8693 token service that binds each intermediate token to the SPIFFE ID
/// it was issued for, and issues a final token only to that identity.
pub struct TokenService {
    recorder: HttpRecorder,
    state: Arc<Mutex<TokenState>>,
}

impl TokenService {
    pub async fn start(stored_token: String) -> Result<Self> {
        let state = Arc::new(Mutex::new(TokenState::default()));
        let shared = state.clone();
        let recorder = HttpRecorder::serve(move |request| {
            answer_token_request(request, &shared, &stored_token)
        })
        .await?;
        Ok(Self { recorder, state })
    }

    pub fn port(&self) -> u16 {
        self.recorder.port
    }

    pub fn exchanges(&self) -> Vec<Exchange> {
        self.state.lock().unwrap().exchanges.clone()
    }
}

fn answer_token_request(request: &Request, state: &Mutex<TokenState>, stored: &str) -> Response {
    let fields: HashMap<String, String> = url::form_urlencoded::parse(request.body.as_bytes())
        .into_owned()
        .collect();
    let field = |name: &str| fields.get(name).cloned().unwrap_or_default();
    let assertion_subject = claims(&field("client_assertion"))["sub"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let well_formed = field("grant_type") == "urn:ietf:params:oauth:grant-type:token-exchange"
        && field("client_assertion_type") == CLIENT_ASSERTION_TYPE
        && field("subject_token_type") == TOKEN_TYPE_ACCESS_TOKEN
        && assertion_subject.starts_with("spiffe://");
    let issued = {
        let mut state = state.lock().unwrap();
        let subject_token = field("subject_token");
        let audience = field("audience");
        if !well_formed {
            None
        } else if subject_token == stored {
            // The gateway exchanges the user's token for the sandbox identity
            // named in `audience`.
            let token = format!("intermediate-{}", state.intermediates.len() + 1);
            state.intermediates.insert(token.clone(), audience.clone());
            state.exchanges.push(Exchange {
                assertion_subject,
                audience,
                intermediate: true,
            });
            Some(token)
        } else if state.intermediates.get(&subject_token) == Some(&assertion_subject) {
            // Only the identity an intermediate token names may redeem it.
            let sandbox = assertion_subject.rsplit('/').next().unwrap_or_default();
            let token = format!("final-{sandbox}-{}", state.exchanges.len() + 1);
            state.exchanges.push(Exchange {
                assertion_subject,
                audience,
                intermediate: false,
            });
            Some(token)
        } else {
            None
        }
    };
    match issued {
        Some(token) => Response::json(&serde_json::json!({
            "access_token": token,
            "issued_token_type": TOKEN_TYPE_ACCESS_TOKEN,
            "token_type": "Bearer",
            "expires_in": 300,
        })),
        None => Response::json(&serde_json::json!({"error": "invalid_grant"})).status(400),
    }
}

/// Protected endpoint that reports which sandbox a final token was issued
/// to: `SAW:<sandbox-id>` for `Bearer final-<sandbox-id>-<n>`.
pub struct Target {
    recorder: HttpRecorder,
    seen_tokens: Arc<Mutex<HashMap<String, String>>>,
}

impl Target {
    pub async fn start() -> Result<Self> {
        let seen_tokens = Arc::new(Mutex::new(HashMap::new()));
        let observed = seen_tokens.clone();
        let recorder = HttpRecorder::serve(move |request| {
            let authorization = request.header("authorization").unwrap_or_default();
            let seen = authorization
                .strip_prefix("Bearer final-")
                .and_then(|rest| rest.rsplit_once('-'))
                .map_or_else(|| "SAW:NONE".to_string(), |(id, _)| format!("SAW:{id}"));
            observed.lock().unwrap().insert(seen.clone(), authorization);
            Response::text(seen)
        })
        .await?;
        Ok(Self {
            recorder,
            seen_tokens,
        })
    }

    pub fn port(&self) -> u16 {
        self.recorder.port
    }

    /// The `Authorization` header of the latest request answered with `seen`.
    pub fn seen_token(&self, seen: &str) -> Option<String> {
        self.seen_tokens.lock().unwrap().get(seen).cloned()
    }
}

/// Put a selectorless Service named `cx.name("sts")` in front of the token
/// service on the node at `port`, deleted when the test ends, and return its
/// token endpoint: an in-cluster `http://<service>.<namespace>.svc` URL,
/// which gateways and supervisors accept without TLS.
pub async fn expose_token_service(cx: &Context, cluster: &Cluster, port: u16) -> Result<String> {
    let name = cx.name("sts");
    let namespace = cluster.namespace().to_string();
    let address = node_address(cluster).await?;
    let services = cluster.api::<Service>();
    let slices = cluster.api::<EndpointSlice>();
    let (cleanup_services, cleanup_slices, owned) =
        (services.clone(), slices.clone(), name.clone());
    cx.on_cleanup(format!("delete token Service {name}"), async move || {
        for result in [
            cleanup_services
                .delete(&owned, &DeleteParams::default())
                .await
                .map(drop),
            cleanup_slices
                .delete(&owned, &DeleteParams::default())
                .await
                .map(drop),
        ] {
            match result {
                Ok(()) => {}
                Err(kube::Error::Api(status)) if status.code == 404 => {}
                Err(error) => return Err(Error::msg(format!("delete {owned}: {error}"))),
            }
        }
        Ok(())
    });
    let service = Service {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(k8s_openapi::api::core::v1::ServiceSpec {
            ports: Some(vec![ServicePort {
                name: Some("http".into()),
                port: 80,
                target_port: Some(IntOrString::Int(port.into())),
                ..ServicePort::default()
            }]),
            ..Default::default()
        }),
        ..Service::default()
    };
    services
        .create(&PostParams::default(), &service)
        .await
        .kube_context(format!("create Service {name}"))?;
    let slice = EndpointSlice {
        metadata: ObjectMeta {
            name: Some(name.clone()),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_string(),
                name.clone(),
            )])),
            ..ObjectMeta::default()
        },
        address_type: if address.contains(':') {
            "IPv6"
        } else {
            "IPv4"
        }
        .into(),
        ports: Some(vec![EndpointPort {
            name: Some("http".into()),
            port: Some(port.into()),
            ..EndpointPort::default()
        }]),
        endpoints: vec![Endpoint {
            addresses: vec![address],
            ..Endpoint::default()
        }],
    };
    slices
        .create(&PostParams::default(), &slice)
        .await
        .kube_context(format!("create EndpointSlice {name}"))?;
    Ok(format!("http://{name}.{namespace}.svc.cluster.local/token"))
}

/// The address of the node the tests and their host servers run on: the
/// cluster's only node.
async fn node_address(cluster: &Cluster) -> Result<String> {
    let nodes = cluster
        .cluster_api::<Node>()
        .list(&ListParams::default())
        .await
        .kube_context("list nodes")?
        .items;
    let [node] = nodes.as_slice() else {
        return Err(Error::msg(format!(
            "the token service runs on the test host, which must be the cluster's only node; found {} nodes",
            nodes.len()
        )));
    };
    node.status
        .as_ref()
        .and_then(|status| status.addresses.as_ref())
        .into_iter()
        .flatten()
        .find(|address| address.type_ == "InternalIP")
        .map(|address| address.address.clone())
        .ok_or_else(|| Error::msg("the node has no InternalIP"))
}

/// A provider profile, `id`, whose bearer credential comes from the RFC 8693
/// exchange at `token_endpoint`, bound to `target_port` on the test host.
pub fn profile(id: &str, token_endpoint: &str, target_port: u16) -> String {
    format!(
        r"id: {id}
display_name: E2E sandbox identity
description: Token exchange with the sandbox's SPIFFE JWT-SVID
category: other
credentials:
  - name: {SUBJECT_TOKEN}
    description: Stored user subject token
    required: true
  - name: access_token
    description: Access token obtained through token exchange
    required: false
    auth_style: bearer
    header_name: Authorization
    token_grant:
      grant_type: token_exchange
      token_endpoint: {token_endpoint}
      audience: e2e-service
      jwt_svid_audience: {token_endpoint}
      client_assertion_type: {CLIENT_ASSERTION_TYPE}
      requested_token_type: {TOKEN_TYPE_ACCESS_TOKEN}
      cache_ttl_seconds: 300
      subject_token:
        source: provider_credential
        credential: {SUBJECT_TOKEN}
        subject_token_type: {TOKEN_TYPE_ACCESS_TOKEN}
endpoints:
  - host: {TEST_HOST}
    port: {target_port}
    path: /**
    protocol: rest
    access: read-write
    enforcement: enforce
    allowed_ips:
      - 10.0.0.0/8
      - 172.16.0.0/12
      - 192.168.0.0/16
binaries:
  - /**
"
    )
}

/// What the sandbox saw calling the protected target: `SAW:<sandbox-id>`,
/// `DENIED` for a refused grant, or a failure description.
fn call_script(port: u16) -> String {
    format!(
        r#"
import urllib.error, urllib.request, uuid

def canonical_request_id(value):
    try:
        return str(uuid.UUID(value)) == value
    except (TypeError, ValueError, AttributeError):
        return False

try:
    with urllib.request.urlopen("http://{TEST_HOST}:{port}/resource", timeout=20) as response:
        print(response.read().decode())
except urllib.error.HTTPError as error:
    request_id = error.headers.get("x-openshell-request-id", "")
    if error.code == 502 and canonical_request_id(request_id):
        print("DENIED")
    else:
        print(f"HTTP-{{error.code}}")
except OSError:
    print("UNREACHABLE")
"#
    )
}

/// Call the protected target on `port` from `sandbox`.
pub async fn call(sandbox: &Sandbox, port: u16) -> Result<String> {
    let output = sandbox.exec(["python3", "-c", &call_script(port)]).await?;
    output
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| {
            line.starts_with("SAW:")
                || *line == "DENIED"
                || line.starts_with("HTTP-")
                || *line == "UNREACHABLE"
        })
        .map(str::to_string)
        .ok_or_else(|| {
            Error::msg(format!(
                "no call result from {}:\n{}{}",
                sandbox.name(),
                output.stdout,
                output.stderr
            ))
        })
}

/// Call until the sandbox sees `expected`, as SPIRE propagates a new entry to
/// its agent and a restarted sandbox instance becomes ready.
pub async fn call_until(sandbox: &Sandbox, port: u16, expected: &str) -> Result {
    poll_until(
        &format!("{} to see {expected}", sandbox.name()),
        CALL_TIMEOUT,
        Duration::from_secs(2),
        async || {
            Ok(match call(sandbox, port).await {
                Ok(seen) if seen == expected => Poll::Ready(()),
                Ok(seen) => Poll::Pending(format!("saw {seen}")),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await
}

/// The ID the gateway signs session JWTs with, from its `gateway.toml`.
pub async fn gateway_id(cluster: &Cluster) -> Result<String> {
    cluster
        .api::<ConfigMap>()
        .list(&ListParams::default())
        .await
        .kube_context("list the release's ConfigMaps")?
        .items
        .iter()
        .filter_map(|map| map.data.as_ref()?.get("gateway.toml"))
        .flat_map(|toml| toml.lines())
        .find_map(|line| {
            let value = line.trim().strip_prefix("gateway_id = \"")?;
            value.strip_suffix('"').map(str::to_string)
        })
        .ok_or_else(|| Error::msg("no gateway_id in the gateway's TOML"))
}

fn static_entries() -> ApiResource {
    ApiResource {
        group: "spire.spiffe.io".into(),
        version: "v1alpha1".into(),
        api_version: "spire.spiffe.io/v1alpha1".into(),
        kind: "ClusterStaticEntry".into(),
        plural: "clusterstaticentries".into(),
    }
}

/// Register the SPIFFE ID the gateway acts as for `sandbox`, `sandbox_id`,
/// for object-reference attestation by agents with parent `agent_id`, and
/// delete the entry when the test ends.
pub async fn register(
    cx: &Context,
    cluster: &Cluster,
    spire: &Spire,
    gateway_id: &str,
    sandbox: &Sandbox,
    agent_id: &str,
) -> Result {
    let uid = cluster
        .sandbox_object(sandbox.name())
        .await?
        .metadata
        .uid
        .ok_or_else(|| Error::msg(format!("Sandbox object for {} has no UID", sandbox.name())))?;
    let sandbox_id = sandbox.id();
    let name = format!("openshell-sandbox-{sandbox_id}");
    let resource = static_entries();
    let api = Api::<DynamicObject>::all_with(cluster.client().clone(), &resource);
    let (cleanup, owned) = (api.clone(), name.clone());
    cx.on_cleanup(
        format!("delete registration {name}"),
        async move || match cleanup.delete(&owned, &DeleteParams::default()).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.code == 404 => Ok(()),
            Err(error) => Err(Error::msg(format!("delete registration {owned}: {error}"))),
        },
    );
    let mut entry = DynamicObject::new(&name, &resource).data(serde_json::json!({
        "spec": {
            "className": spire.class_name(),
            "spiffeID": spiffe_id(gateway_id, sandbox_id),
            "parentID": agent_id,
            "selectors": [
                "k8s:resource:sandboxes.agents.x-k8s.io",
                format!("k8s:uid:{uid}"),
            ],
        },
    }));
    entry.metadata.labels = Some(BTreeMap::from([(
        ENTRY_LABEL.to_string(),
        cx.run_id().to_string(),
    )]));
    api.create(&PostParams::default(), &entry)
        .await
        .kube_context(format!("register {name}"))?;
    Ok(())
}

/// Fail if `pod` has a SPIFFE socket, SPIRE mount, or SPIFFE environment.
/// Only access-bearing fields count: image tags and node names may
/// legitimately contain "spiffe".
pub fn assert_no_spiffe_access(pod: &Pod) -> Result {
    let pod = serde_json::to_value(pod).context("serialize a Pod")?;
    let spec = &pod["spec"];
    let containers = ["containers", "initContainers", "ephemeralContainers"]
        .into_iter()
        .filter_map(|field| spec[field].as_array())
        .flatten()
        .map(|container| {
            serde_json::json!({
                "env": container["env"],
                "mounts": container["volumeMounts"],
                "args": container["args"],
            })
        })
        .collect::<Vec<_>>();
    let access = serde_json::json!({ "volumes": spec["volumes"], "containers": containers })
        .to_string()
        .to_lowercase();
    testkit::ensure!(
        !access.contains("spiffe") && !access.contains("spire"),
        "Pod {} carries SPIFFE access",
        pod["metadata"]["name"]
    );
    Ok(())
}

/// Fail unless `sandbox` holds no SPIFFE socket, environment, or SVID.
pub async fn assert_sandbox_holds_no_spiffe_material(sandbox: &Sandbox) -> Result {
    let script = r#"
import base64, json, os, re
leaks = [name for name in os.environ if "SPIFFE" in name.upper() or "SPIRE" in name.upper()]
leaks += [path for path in ("/spiffe-workload-api", "/run/spire", "/tmp/spire-agent") if os.path.exists(path)]
for value in os.environ.values():
    for token in re.findall(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        try:
            payload = token.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        except (ValueError, UnicodeError):
            continue
        if str(claims.get("sub", "")).startswith("spiffe://openshell.local/"):
            leaks.append("svid-in-environment")
print("LEAKS:" + ",".join(leaks) if leaks else "NO-SPIFFE")
"#;
    let output = sandbox.exec(["python3", "-c", script]).await?;
    testkit::ensure!(
        output.stdout.lines().any(|line| line.trim() == "NO-SPIFFE"),
        "{} holds SPIFFE material:\n{}",
        sandbox.name(),
        output.stdout
    );
    Ok(())
}

/// Operator-side probe of one generation's launch bearer. It never refreshes
/// that bearer, and uses server-authenticated TLS without a user certificate.
/// Tokens stay in memory and are never included in failure messages.
pub struct BrokerProbe {
    client: testkit::sdk::OpenShellClient,
    bearer: String,
    credential_key: String,
    pub epoch: u64,
}

#[derive(Deserialize)]
struct LaunchMaterial {
    auth: LaunchAuth,
}

#[derive(Deserialize)]
struct LaunchAuth {
    gateway_token: String,
    auth_epoch: u64,
}

impl BrokerProbe {
    /// Read the bearer from the shared launch Secret of `sandbox_id` and
    /// check the gateway authorizes it now.
    pub async fn capture(cluster: &Cluster, sandbox_id: &str) -> Result<Self> {
        let secrets = Api::<Secret>::all(cluster.client().clone())
            .list(&ListParams::default().labels(&format!(
                "{}={sandbox_id},{LAUNCH_SECRET_COMPONENT}",
                crate::SANDBOX_ID_LABEL
            )))
            .await
            .kube_context(format!("list the launch Secrets of {sandbox_id}"))?
            .items;
        let materials = secrets
            .iter()
            .filter_map(|secret| secret.data.as_ref()?.get("instance.json"))
            .collect::<Vec<_>>();
        let [material] = materials.as_slice() else {
            return Err(Error::msg(format!(
                "expected one shared launch Secret for {sandbox_id}, found {}",
                materials.len()
            )));
        };
        let launch: LaunchMaterial =
            serde_json::from_slice(&material.0).context("parse launch material")?;
        let gateway = testkit::Gateway::from_env()?;
        testkit::ensure!(
            gateway.endpoint.starts_with("https://"),
            "the SPIFFE fixture requires TLS"
        );
        let client = gateway
            .connect_with_token(Some(&launch.auth.gateway_token))
            .await?;
        let environment = client
            .raw_grpc()
            .get_sandbox_provider_environment(proto::GetSandboxProviderEnvironmentRequest {
                sandbox_id: sandbox_id.to_string(),
                supports_static_credential_bindings: true,
                supports_stable_placeholder_environment_keys: true,
            })
            .await
            .map_err(|status| {
                Error::msg(format!(
                    "the launch bearer is not authorized now: {}",
                    status.code()
                ))
            })?
            .into_inner();
        let mut keys = environment.dynamic_credentials.into_keys();
        let credential_key = keys
            .next()
            .ok_or_else(|| Error::msg("no configured token grant key"))?;
        testkit::ensure!(
            keys.next().is_none(),
            "the fixture must have exactly one configured grant"
        );
        Ok(Self {
            client,
            bearer: launch.auth.gateway_token,
            credential_key,
            epoch: launch.auth.auth_epoch,
        })
    }

    /// The bearer, for inspection. Never print it.
    pub fn bearer(&self) -> &str {
        &self.bearer
    }

    /// A provider access token and its lifetime, or the code the gateway
    /// refused it with.
    pub async fn access_token(&self) -> std::result::Result<(String, Duration), testkit::GrpcCode> {
        let response = self
            .client
            .raw_grpc()
            .get_sandbox_provider_access_token(proto::GetSandboxProviderAccessTokenRequest {
                credential_key: self.credential_key.clone(),
            })
            .await
            .map_err(|status| status.code())?
            .into_inner();
        let lifetime = response.expires_after.map_or(Duration::ZERO, |after| {
            Duration::new(
                u64::try_from(after.seconds).unwrap_or_default(),
                u32::try_from(after.nanos).unwrap_or_default(),
            )
        });
        Ok((response.access_token, lifetime))
    }
}

/// What tests of gateway-owned SPIFFE identities share: a token service and
/// protected target on the test host, a provider whose bearer credential
/// comes from their exchange, and the gateway's identity.
pub struct Setup {
    pub cluster: Cluster,
    pub spire: Spire,
    pub tokens: TokenService,
    pub target: Target,
    pub provider: String,
    pub gateway_id: String,
}

impl Setup {
    /// Wait until the shared supervisor pool, two members or more, is
    /// attached, then start the token service and target and install the
    /// provider.
    pub async fn start(cx: &Context) -> Result<Self> {
        let cluster = Cluster::from_env().await?;
        let spire = Spire::from_env()?;
        let members = supervisor_pods(&cluster).await?;
        testkit::ensure!(
            members.len() >= 2,
            "SPIFFE failover needs two supervisor members, found {members:?}"
        );
        wait_until_attached(&cluster, &members).await?;
        let stored_token = format!("stored-{}", cx.run_id());
        let tokens = TokenService::start(stored_token.clone()).await?;
        let target = Target::start().await?;
        let token_endpoint = expose_token_service(cx, &cluster, tokens.port()).await?;
        let provider = cx.name("spiffe");
        let profile = profile(&provider, &token_endpoint, target.port());
        cx.install_provider(&provider, &profile, &[(SUBJECT_TOKEN, &stored_token)])
            .await?;
        let gateway_id = gateway_id(&cluster).await?;
        Ok(Self {
            cluster,
            spire,
            tokens,
            target,
            provider,
            gateway_id,
        })
    }

    /// Create a sandbox named `cx.name(suffix)` with the provider, whose
    /// main process counts in memory, and wait until it counts.
    pub async fn sandbox(&self, cx: &Context, suffix: &str) -> Result<Sandbox> {
        let sandbox = cx
            .sandbox(suffix)
            .image(testkit::python_image())
            .providers([self.provider.as_str()])
            .command(["sh", "-c", COUNTER_MAIN])
            .create_ready()
            .await?;
        poll_until(
            &format!("{} to start counting", sandbox.name()),
            Duration::from_mins(2),
            Duration::from_secs(2),
            async || {
                Ok(match main_process(&sandbox).await {
                    Ok(_) => Poll::Ready(()),
                    Err(error) => Poll::Pending(error.to_string()),
                })
            },
        )
        .await?;
        Ok(sandbox)
    }

    /// A sandbox from [`Setup::sandbox`] whose registered identity the
    /// target sees. Before the registration, the shared supervisor has no
    /// identity to act as, and never falls back to its own.
    pub async fn registered_sandbox(&self, cx: &Context, suffix: &str) -> Result<Sandbox> {
        let sandbox = self.sandbox(cx, suffix).await?;
        let port = self.target.port();
        let seen = call(&sandbox, port).await?;
        testkit::ensure!(
            seen == "DENIED",
            "an unregistered sandbox must be denied, saw {seen}"
        );
        testkit::ensure!(
            self.tokens.exchanges().is_empty(),
            "an unregistered sandbox must not reach the token service: {:?}",
            self.tokens.exchanges()
        );
        self.register(cx, &sandbox).await?;
        call_until(&sandbox, port, &Self::saw(&sandbox)).await?;
        Ok(sandbox)
    }

    /// Stop and start `sandbox`, a new generation with an empty cache, and
    /// wait until it acquires its identity again.
    pub async fn fresh_acquisition(&self, sandbox: &Sandbox) -> Result {
        sandbox.stop().await?;
        sandbox.start().await?;
        call_until(sandbox, self.target.port(), &Self::saw(sandbox)).await
    }

    /// Register `sandbox`'s identity under the Broker agents' parent.
    pub async fn register(&self, cx: &Context, sandbox: &Sandbox) -> Result {
        register(
            cx,
            &self.cluster,
            &self.spire,
            &self.gateway_id,
            sandbox,
            &broker_agent_parent_id(),
        )
        .await
    }

    /// The SPIFFE ID the gateway acts as for `sandbox`.
    pub fn spiffe_id(&self, sandbox: &Sandbox) -> String {
        spiffe_id(&self.gateway_id, sandbox.id())
    }

    /// What the target answers a call from `sandbox` with its own token.
    pub fn saw(sandbox: &Sandbox) -> String {
        format!("SAW:{}", sandbox.id())
    }
}
