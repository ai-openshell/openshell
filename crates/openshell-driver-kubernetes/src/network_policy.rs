// SPDX-License-Identifier: Apache-2.0

//! Reconcile only names derived from this gateway's configuration and live
//! Sandboxes. A watch event is a hint, never the source of a repair.

use super::*;
use crate::sandbox_runtime::{
    NAMESPACE_SUPERVISOR_EGRESS_POLICY_NAME, NAMESPACE_WORKLOAD_POLICY_NAME,
};
use k8s_openapi::api::rbac::v1::{RoleBinding, RoleRef, Subject};
use std::collections::HashMap;
use std::sync::Mutex;
use tokio::time::Instant;

pub(super) const DRIFT: &str = "openshell.ai/network-policy-drift";
const RENDERED_BY: &str = "openshell.ai/rendered-by";
const GUARD_BINDING: &str = "openshell-networkpolicy-guard";
type WatchResult = Result<WatchSandboxesEvent, KubernetesDriverError>;
type Sender = mpsc::Sender<WatchResult>;

#[derive(Default)]
pub(super) struct Guard {
    // The gateway already owns the watch lease. Don't retain the watch after
    // its consumer disconnects or start two watchers for the same namespace.
    active: Mutex<Option<Active>>,
}

struct Active {
    tx: mpsc::WeakSender<WatchResult>,
    namespaces: HashSet<String>,
}

impl Guard {
    fn activate(&self, tx: &Sender) {
        *self.active.lock().unwrap() = Some(Active {
            tx: tx.downgrade(),
            namespaces: HashSet::new(),
        });
    }

    fn register(&self, namespace: &str) -> Option<Sender> {
        let mut active = self.active.lock().unwrap();
        let active = active.as_mut()?;
        let tx = active.tx.upgrade()?;
        (!tx.is_closed() && active.namespaces.insert(namespace.into())).then_some(tx)
    }

    async fn emit(&self, id: &str, namespace: &str, policy: &str, reason: &str) {
        let tx = self
            .active
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|a| a.tx.upgrade());
        let Some(tx) = tx else { return };
        let repaired = reason == "NetworkPolicyRepaired";
        let event = PlatformEvent {
            event_time: openshell_core::time::timestamp_from_millis(openshell_core::time::now_ms())
                .ok(),
            source: "openshell-kubernetes".into(),
            r#type: if repaired { "Normal" } else { "Warning" }.into(),
            reason: reason.into(),
            message: if repaired {
                format!("Restored NetworkPolicy {policy}")
            } else {
                format!("Suspended sandbox after NetworkPolicy {policy} changed")
            },
            metadata: HashMap::from([
                ("namespace".into(), namespace.into()),
                ("network_policy".into(), policy.into()),
            ]),
        };
        let _ = tx
            .send(Ok(WatchSandboxesEvent {
                payload: Some(watch_sandboxes_event::Payload::PlatformEvent(
                    WatchSandboxesPlatformEvent {
                        sandbox_id: id.into(),
                        event: Some(event),
                    },
                )),
            }))
            .await;
    }
}

/// Bounded per name, so a controller fighting a single repair cannot disable
/// the guard for the namespace. Expire entries for deleted Sandboxes as well.
#[derive(Default)]
struct Budget(HashMap<String, (Instant, u8)>);

impl Budget {
    fn take(&mut self, name: &str) -> bool {
        let now = Instant::now();
        self.0
            .retain(|_, (start, _)| now.duration_since(*start) < Duration::from_mins(1));
        let (_, attempts) = self.0.entry(name.into()).or_insert((now, 0));
        if *attempts >= 5 {
            warn!(
                policy = name,
                "NetworkPolicy repair budget exhausted; check for competing controllers"
            );
            return false;
        }
        *attempts += 1;
        true
    }
}

#[derive(Default)]
struct Pending {
    all: bool,
    names: HashSet<String>,
}

impl Pending {
    fn observe(&mut self, event: Event<NetworkPolicy>) {
        match event {
            Event::Init | Event::InitApply(_) => {}
            Event::InitDone => self.all = true,
            Event::Apply(policy) | Event::Delete(policy) => {
                if let Some(name) = policy.metadata.name {
                    self.names.insert(name);
                }
            }
        }
    }
    fn contains(&self, name: &str) -> bool {
        self.all || self.names.contains(name)
    }
}

impl KubernetesComputeDriver {
    pub(super) async fn ensure_guard_binding(
        &self,
        namespace: &str,
    ) -> Result<(), KubernetesDriverError> {
        // Outside Helm the operator can supply namespaced Roles directly.
        let Ok(role) = std::env::var("OPENSHELL_NETWORK_POLICY_GUARD_ROLE") else {
            return Ok(());
        };
        let account = std::env::var("OPENSHELL_SERVICE_ACCOUNT_NAME").map_err(|_| {
            KubernetesDriverError::Precondition("missing gateway ServiceAccount name".into())
        })?;
        let gateway_namespace = std::env::var("OPENSHELL_POD_NAMESPACE").map_err(|_| {
            KubernetesDriverError::Precondition("missing gateway Pod namespace".into())
        })?;
        let binding = RoleBinding {
            metadata: ObjectMeta {
                name: Some(GUARD_BINDING.into()),
                ..Default::default()
            },
            role_ref: RoleRef {
                api_group: "rbac.authorization.k8s.io".into(),
                kind: "ClusterRole".into(),
                name: role,
            },
            subjects: Some(vec![Subject {
                kind: "ServiceAccount".into(),
                name: account,
                namespace: Some(gateway_namespace),
                ..Default::default()
            }]),
        };
        let api = Api::<RoleBinding>::namespaced(self.client.clone(), namespace);
        let current = match api
            .get_opt(GUARD_BINDING)
            .await
            .map_err(KubernetesDriverError::from_kube)?
        {
            Some(value) => value,
            None => match api.create(&PostParams::default(), &binding).await {
                Ok(_) => return Ok(()),
                Err(KubeError::Api(e)) if e.code == 409 => api
                    .get(GUARD_BINDING)
                    .await
                    .map_err(KubernetesDriverError::from_kube)?,
                Err(e) => return Err(KubernetesDriverError::from_kube(e)),
            },
        };
        if current.role_ref != binding.role_ref || current.subjects != binding.subjects {
            return Err(KubernetesDriverError::Precondition(format!(
                "unexpected {GUARD_BINDING} RoleBinding in {namespace}"
            )));
        }
        Ok(())
    }

    pub(super) fn start_policy_guard(&self, tx: &Sender) {
        self.policy_guard.activate(tx);
        if self.workspace_mode() == WorkspaceMode::Shared {
            self.watch_policies(&self.config.namespace);
        } else if self.workspace_mode() == WorkspaceMode::Managed {
            let driver = self.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(SANDBOX_RUNTIME_RECONCILE_INTERVAL);
                loop {
                    tokio::select! {
                        () = tx.closed() => return,
                        _ = tick.tick() => driver.discover_managed_namespaces().await,
                    }
                }
            });
        }
    }

    async fn discover_managed_namespaces(&self) {
        let api = Api::<Namespace>::all(self.client.clone());
        let selector = format!(
            "{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE},{LABEL_GATEWAY_ID}={}",
            self.config.gateway_id
        );
        let list = match api
            .list_metadata(&ListParams::default().labels(&selector))
            .await
        {
            Ok(list) => list,
            Err(error) => {
                warn!(%error, "cannot discover managed namespaces for NetworkPolicy watches");
                return;
            }
        };
        for item in list {
            let Some(ns) = item.metadata.name.as_deref() else {
                continue;
            };
            if self.owns_guard_namespace(&item.metadata, ns) {
                self.watch_policies(ns);
            }
        }
    }

    fn owns_guard_namespace(&self, meta: &ObjectMeta, ns: &str) -> bool {
        let Some(labels) = meta.labels.as_ref() else {
            return false;
        };
        let Some(workspace) = labels.get(LABEL_SANDBOX_WORKSPACE) else {
            return false;
        };
        let gateway = &self.config.gateway_id;
        meta.deletion_timestamp.is_none()
            && is_namespace_owned_by_gateway(Some(labels), gateway)
            && (ns == managed_namespace(gateway, workspace)
                || ns == format!("{}{workspace}", managed_namespace_prefix(gateway)))
    }

    pub(super) fn watch_policies(&self, ns: &str) {
        if !self.accepts_auth_namespace(ns) {
            return;
        }
        let Some(tx) = self.policy_guard.register(ns) else {
            return;
        };
        let driver = self.clone();
        let namespace = ns.to_owned();
        tokio::spawn(async move {
            tokio::select! {
                () = tx.closed() => (),
                () = driver.run_policy_watch(&namespace) => (),
            }
            if let Some(active) = driver.policy_guard.active.lock().unwrap().as_mut()
                && active
                    .tx
                    .upgrade()
                    .is_some_and(|current| current.same_channel(&tx))
            {
                active.namespaces.remove(&namespace);
            }
        });
    }

    async fn policy_namespace_active(&self, ns: &str) -> Result<bool, KubernetesDriverError> {
        if self.workspace_mode() != WorkspaceMode::Managed {
            return Ok(self.accepts_auth_namespace(ns));
        }
        let namespace = Api::<Namespace>::all(self.client.clone())
            .get_metadata_opt(ns)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        Ok(namespace.is_some_and(|item| self.owns_guard_namespace(&item.metadata, ns)))
    }

    async fn run_policy_watch(&self, ns: &str) {
        if self.workspace_mode() == WorkspaceMode::Managed {
            if !matches!(self.policy_namespace_active(ns).await, Ok(true)) {
                return;
            }
            if let Err(error) = self.ensure_guard_binding(ns).await {
                warn!(%error, ns, "cannot bind NetworkPolicy guard; retaining periodic checks");
            }
        }
        let policies = Api::<NetworkPolicy>::namespaced(self.watch_client.clone(), ns);
        let config = watcher::Config::default()
            .labels(&format!("{LABEL_MANAGED_BY}={LABEL_MANAGED_BY_VALUE}"));
        let mut events =
            recovering_watcher_stream(watcher::watcher(policies, config), "network-policy").boxed();
        let mut poll = tokio::time::interval(SANDBOX_RUNTIME_RECONCILE_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut budget = Budget::default();
        let mut pending = Pending::default();
        loop {
            tokio::select! {
                _ = poll.tick() => pending.all = true,
                event = events.next() => {
                    let Some(event) = event else { return };
                    pending.observe(event);
                    if !pending.all && pending.names.is_empty() { continue; }
                }
            }
            // Coalesce bursts, with a fixed deadline so continuous edits
            // cannot push the check back indefinitely.
            let until = Instant::now() + Duration::from_millis(50);
            while let Ok(Some(event)) = tokio::time::timeout_at(until, events.next()).await {
                pending.observe(event);
            }
            for attempt in 0..3 {
                match self.reconcile_policies(ns, &pending, &mut budget).await {
                    Ok(false) => return,
                    Ok(true) => break,
                    Err(error) => {
                        warn!(%error, ns, attempt, "NetworkPolicy reconciliation will retry");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            pending = Pending::default();
        }
    }

    async fn reconcile_policies(
        &self,
        ns: &str,
        pending: &Pending,
        budget: &mut Budget,
    ) -> Result<bool, KubernetesDriverError> {
        if !self.policy_namespace_active(ns).await? {
            return Ok(false);
        }
        let sandboxes = self
            .supported_agent_sandbox_api(self.client.clone(), ns)
            .await
            .map_err(KubernetesDriverError::Message)?;
        let listed = sandboxes
            .api
            .list(&ListParams::default().labels(&self.openshell_sandbox_selector()))
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        let owners: Vec<_> = listed
            .items
            .iter()
            .filter(|s| {
                s.metadata.deletion_timestamp.is_none() && sandbox_id_from_object(s).is_ok()
            })
            .collect();
        let policies = Api::<NetworkPolicy>::namespaced(self.client.clone(), ns);
        let guard = Scope {
            driver: self,
            ns,
            sandboxes: &sandboxes,
            policies: &policies,
            pending,
        };
        let mut failure = None;
        // A broken control Service or one raced write must not block the other
        // repairs. Re-list owners on retry instead of replaying stale requests.
        // An edited namespace fence must not block the next create after the
        // last sandbox has gone away.
        for expected in self.sandbox_runtime_fences(ns, &SandboxRuntimeNames::new("")) {
            if pending.contains(policy_name(&expected))
                && let Err(error) = guard.check(expected, &owners, budget).await
            {
                failure = Some(error);
            }
        }
        if self.workspace_mode() == WorkspaceMode::Managed
            && self.config.managed_ssh_ingress.enabled
            && pending.contains(MANAGED_SSH_NETWORK_POLICY_NAME)
        {
            let ssh = managed_ssh_network_policy(ns, &self.config);
            if let Err(error) = guard.check(ssh, &owners, budget).await {
                failure = Some(error);
            }
        }
        for object in owners {
            if let Err(error) = guard.check_control(object, budget).await {
                failure = Some(error);
            }
        }
        failure.map_or(Ok(true), Err)
    }

    pub(super) async fn suspend_for_policy(
        &self,
        sandboxes: &AgentSandboxApi,
        object: &DynamicObject,
        policy: &str,
    ) -> Result<(), KubernetesDriverError> {
        if (!sandbox_runtime_should_run(object)
            && sandbox_runtime_bootstrap_phase(object)
                != Some(SandboxRuntimeBootstrapPhase::Preparing))
            || sandbox_runtime_bootstrap_operation(object) == Some("stop")
            || object.metadata.deletion_timestamp.is_some()
        {
            return Ok(());
        }
        let (Some(name), Some(namespace), Some(rv)) = (
            object.metadata.name.as_deref(),
            object.metadata.namespace.as_deref(),
            object.metadata.resource_version.as_deref(),
        ) else {
            return Ok(());
        };
        let id = sandbox_id_from_object(object).map_err(KubernetesDriverError::Message)?;
        let api =
            Self::agent_sandbox_api(self.client.clone(), &sandboxes.resource.version, namespace);
        let mut patch = sandbox_runtime_suspension_patch(&sandboxes.resource.version, rv);
        patch["metadata"]["annotations"][DRIFT] = policy.into();
        api.api
            .patch(name, &PatchParams::default(), &Patch::Merge(&patch))
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        self.policy_guard
            .emit(&id, namespace, policy, "NetworkPolicyDrift")
            .await;
        Ok(())
    }
}

struct Scope<'a> {
    driver: &'a KubernetesComputeDriver,
    ns: &'a str,
    sandboxes: &'a AgentSandboxApi,
    policies: &'a Api<NetworkPolicy>,
    pending: &'a Pending,
}

impl Scope<'_> {
    async fn check_control(
        &self,
        object: &DynamicObject,
        budget: &mut Budget,
    ) -> Result<(), KubernetesDriverError> {
        let (Some(name), Some(uid)) = (
            object.metadata.name.as_deref(),
            object.metadata.uid.as_deref(),
        ) else {
            return Ok(());
        };
        let id = sandbox_id_from_object(object).map_err(KubernetesDriverError::Message)?;
        // The lifecycle RPC owns control creation until it has recorded
        // the generation binding. A relist can race that initial creation.
        if sandbox_runtime_bootstrap_phase(object) == Some(SandboxRuntimeBootstrapPhase::Preparing)
            && !object
                .metadata
                .annotations
                .as_ref()
                .is_some_and(|a| a.contains_key(ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID))
        {
            return Ok(());
        }
        let pending = self.pending;
        let physical = warm_pool::physical_resource_id(object, &id);
        let names = SandboxRuntimeNames::new(&physical);
        if !(pending.contains(&names.control_policy)
            || pending.contains(&names.shared_control_policy))
        {
            return Ok(());
        }
        let owner = sandbox_runtime_sandbox_owner_reference(
            name,
            uid,
            &self.sandboxes.resource.api_version,
            false,
        );
        let expected = match supervisor_placement(object)? {
            SupervisorPlacement::Shared { .. }
                if pending.contains(&names.shared_control_policy) =>
            {
                let (_, target) = self.driver.shared_supervisor_target().await?;
                shared_control_policy(
                    self.ns,
                    &names,
                    &physical,
                    &target.namespace,
                    target.selector,
                    target.address.port(),
                    owner,
                )
            }
            SupervisorPlacement::Dedicated
                if pending.contains(&names.control_policy)
                    && sandbox_runtime_control_connection(object)?
                        == KubernetesControlConnection::RuntimeInitiated =>
            {
                control_policy(
                    self.ns,
                    &names,
                    &physical,
                    self.driver.config.sandbox_runtime.boundary_port,
                    owner,
                )
            }
            _ => return Ok(()),
        };
        self.check(expected, &[object], budget).await
    }

    async fn check(
        &self,
        expected: NetworkPolicy,
        owners: &[&DynamicObject],
        budget: &mut Budget,
    ) -> Result<(), KubernetesDriverError> {
        let name = policy_name(&expected);
        let existing = self
            .policies
            .get_opt(name)
            .await
            .map_err(KubernetesDriverError::from_kube)?;
        if existing
            .as_ref()
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
        {
            return Ok(());
        }
        // Namespace fences are installed on first use. A fresh installation
        // with no Sandboxes is not a deletion and must not raise a finding.
        if owners.is_empty()
            && name != MANAGED_SSH_NETWORK_POLICY_NAME
            && existing.is_none()
            && !self.pending.names.contains(name)
        {
            return Ok(());
        }
        let change = policy_change(existing.as_ref(), &expected);
        // Suspend before replacing a changed spec. Legacy supervisor and SSH
        // rules have no binding on the Sandbox, so replacing them first would
        // erase the only evidence on a retry or lease transfer.
        // Bound concurrency so one namespace-wide change doesn't cost a
        // round trip per owner in series. Drain all results even on a conflict.
        let affected = owners.iter().copied().filter(|object| {
            change == Change::Enforcement
                || existing
                    .as_ref()
                    .is_some_and(|policy| stale_binding(object, policy))
        });
        let requests: Vec<_> = affected
            .map(|object| self.driver.suspend_for_policy(self.sandboxes, object, name))
            .collect();
        let mut stops = futures::stream::iter(requests).buffer_unordered(16);
        let mut failure = None;
        while let Some(result) = stops.next().await {
            if let Err(error) = result {
                failure = Some(error);
            }
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if change == Change::Current {
            return Ok(());
        }
        if existing.is_none() && expected.metadata.owner_references.is_some() {
            // A PUT cannot recreate a deleted object. Never POST from the watch
            // payload. Re-read the parent and carry its UID for garbage collection
            // if it is deleted between this check and the POST.
            let owner = owners[0];
            let current = self
                .sandboxes
                .api
                .get_opt(owner.metadata.name.as_deref().unwrap_or_default())
                .await
                .map_err(KubernetesDriverError::from_kube)?;
            if !current.is_some_and(|s| {
                s.metadata.uid == owner.metadata.uid
                    && s.metadata.deletion_timestamp.is_none()
                    && sandbox_runtime_generation(&s) == sandbox_runtime_generation(owner)
            }) {
                return Ok(());
            }
        }
        if !budget.take(name) {
            return Ok(());
        }
        let mut replacement = expected.clone();
        if let Some(current) = existing.as_ref() {
            if current.metadata.resource_version.is_none() {
                return Err(KubernetesDriverError::Message(format!(
                    "NetworkPolicy {name} has no resourceVersion"
                )));
            }
            replacement.metadata = current.metadata.clone();
            if change == Change::Metadata {
                replacement.spec.clone_from(&current.spec);
            }
            replacement
                .metadata
                .labels
                .get_or_insert_default()
                .extend(expected.metadata.labels.clone().unwrap_or_default());
            replacement
                .metadata
                .owner_references
                .clone_from(&expected.metadata.owner_references);
        }
        replacement
            .metadata
            .annotations
            .get_or_insert_default()
            .insert(RENDERED_BY.into(), openshell_core::VERSION.into());
        let params = PostParams::default();
        let stored = if existing.is_some() {
            self.policies.replace(name, &params, &replacement).await
        } else {
            self.policies.create(&params, &replacement).await
        }
        .map_err(KubernetesDriverError::from_kube)?;
        // A mutating admission controller may have changed the result.
        if !is_current(&stored, &expected) {
            return Err(KubernetesDriverError::Precondition(format!(
                "NetworkPolicy {name} changed during repair"
            )));
        }
        let id = owners
            .first()
            .and_then(|s| sandbox_id_from_object(s).ok())
            .unwrap_or_default();
        self.driver
            .policy_guard
            .emit(&id, self.ns, name, "NetworkPolicyRepaired")
            .await;
        Ok(())
    }
}

fn policy_name(policy: &NetworkPolicy) -> &str {
    policy.metadata.name.as_deref().unwrap_or_default()
}

fn stale_binding(object: &DynamicObject, policy: &NetworkPolicy) -> bool {
    let (uid, generation) = match policy_name(policy) {
        NAMESPACE_WORKLOAD_POLICY_NAME => (
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_UID,
            ANNOTATION_SANDBOX_RUNTIME_NETWORK_POLICY_GENERATION,
        ),
        NAMESPACE_SUPERVISOR_EGRESS_POLICY_NAME | MANAGED_SSH_NETWORK_POLICY_NAME => return false,
        _ => (
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_UID,
            ANNOTATION_SANDBOX_RUNTIME_CONTROL_POLICY_GENERATION,
        ),
    };
    object
        .metadata
        .annotations
        .as_ref()
        .is_some_and(|a| a.contains_key(uid))
        && !sandbox_runtime_policy_generation_matches(policy, object, uid, generation)
}

#[derive(Debug, PartialEq, Eq)]
enum Change {
    Current,
    Metadata,
    Enforcement,
}

/// When changing a render, ship its exact alternate here for one release
/// before switching writes. Never select a render from observed annotations.
fn policy_change(current: Option<&NetworkPolicy>, expected: &NetworkPolicy) -> Change {
    // No render changes in this release. Use the same set for create,
    // restart, periodic verification and watch repairs.
    classify(current, expected, &[])
}

pub(super) fn is_current(current: &NetworkPolicy, expected: &NetworkPolicy) -> bool {
    policy_change(Some(current), expected) == Change::Current
}

fn classify(
    current: Option<&NetworkPolicy>,
    expected: &NetworkPolicy,
    compatible: &[NetworkPolicy],
) -> Change {
    let Some(current) = current else {
        return Change::Enforcement;
    };
    let mut result = Change::Enforcement;
    for render in std::iter::once(expected).chain(compatible) {
        if sandbox_runtime_fence_matches(current, render) {
            return Change::Current;
        }
        let mut spec_only = render.clone();
        spec_only.metadata = ObjectMeta::default();
        if sandbox_runtime_fence_matches(current, &spec_only) {
            result = Change::Metadata;
        }
    }
    result
}

pub(super) fn enforcement_changed(
    current: Option<&NetworkPolicy>,
    expected: &NetworkPolicy,
) -> bool {
    policy_change(current, expected) == Change::Enforcement
}

#[cfg(test)]
mod tests {
    use super::super::tests::{kube_test_not_found, kube_test_response, scripted_driver};
    use super::*;
    use http::{Method, StatusCode};
    use k8s_openapi::api::networking::v1::NetworkPolicyEgressRule;
    use serde_json::json;

    #[tokio::test(start_paused = true)]
    async fn budget_is_per_name_and_expires() {
        let mut budget = Budget::default();
        for _ in 0..5 {
            assert!(budget.take("a"));
        }
        assert!(!budget.take("a"));
        assert!(budget.take("b"));
        tokio::time::advance(Duration::from_mins(1)).await;
        assert!(budget.take("a"));
        assert_eq!(budget.0.len(), 1);
    }

    #[test]
    fn relist_checks_missing_names_even_if_no_labeled_policies_remain() {
        let mut pending = Pending::default();
        pending.observe(Event::Init);
        pending.observe(Event::InitDone);
        for name in [
            NAMESPACE_WORKLOAD_POLICY_NAME,
            NAMESPACE_SUPERVISOR_EGRESS_POLICY_NAME,
            MANAGED_SSH_NETWORK_POLICY_NAME,
            "os-control-foo",
            "os-shared-control-foo",
        ] {
            assert!(pending.contains(name));
        }
    }

    #[test]
    fn trusted_adjacent_renders_are_accepted_independently_of_version_stamps() {
        let names = SandboxRuntimeNames::new("a");
        let old = workload_fence("ns", &names, 5500).workload_policy;
        let new = workload_fence("ns", &names, 5501).workload_policy;
        for (write, read) in [(&old, &new), (&new, &old)] {
            let mut seen = read.clone();
            seen.metadata.annotations =
                Some(BTreeMap::from([(RENDERED_BY.into(), "999.0".into())]));
            assert_eq!(
                classify(Some(&seen), write, std::slice::from_ref(read)),
                Change::Current
            );
            assert_eq!(classify(Some(&seen), write, &[]), Change::Enforcement);
            assert_eq!(classify(Some(&seen), read, &[]), Change::Current);
            seen.spec.as_mut().unwrap().egress = Some(vec![NetworkPolicyEgressRule::default()]);
            assert_eq!(
                classify(Some(&seen), write, std::slice::from_ref(read)),
                Change::Enforcement
            );
        }
    }

    #[tokio::test]
    async fn relist_does_not_recreate_control_after_its_sandbox_disappears() {
        let (driver, steps, writes) = scripted_driver(
            KubernetesComputeConfig::default(),
            vec![
                (
                    Method::GET,
                    "/apis/networking.k8s.io/v1/namespaces/ns/networkpolicies/os-control-id",
                    kube_test_not_found("networkpolicies", "os-control-id"),
                ),
                (
                    Method::GET,
                    "/apis/agents.x-k8s.io/v1beta1/namespaces/ns/sandboxes/sb",
                    kube_test_not_found("sandboxes", "sb"),
                ),
            ],
        );
        let policies = Api::<NetworkPolicy>::namespaced(driver.client.clone(), "ns");
        let sandboxes = KubernetesComputeDriver::agent_sandbox_api(
            driver.client.clone(),
            SANDBOX_VERSION_V1BETA1,
            "ns",
        );
        let owner = sandbox_runtime_sandbox_owner_reference(
            "sb",
            "old-uid",
            &sandboxes.resource.api_version,
            false,
        );
        let expected = control_policy("ns", &SandboxRuntimeNames::new("id"), "id", 5500, owner);
        let stale = serde_json::from_value(json!({
            "metadata": {"name": "sb", "uid": "old-uid", "namespace": "ns"},
            "spec": {"operatingMode": "Suspended"}
        }))
        .unwrap();
        let mut pending = Pending::default();
        pending.observe(Event::InitDone);
        Scope {
            driver: &driver,
            ns: "ns",
            sandboxes: &sandboxes,
            policies: &policies,
            pending: &pending,
        }
        .check(expected, &[&stale], &mut Budget::default())
        .await
        .unwrap();
        assert!(steps.lock().unwrap().is_empty());
        assert!(writes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn completed_alpha_stop_has_a_restartable_drift_reason() {
        let driver = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let stopped = serde_json::from_value(json!({
            "apiVersion": "agents.x-k8s.io/v1alpha1", "kind": "Sandbox",
            "metadata": {
                "name": "sb", "namespace": "ns",
                "annotations": {DRIFT: NAMESPACE_WORKLOAD_POLICY_NAME},
                "labels": {
                    LABEL_MANAGED_BY: LABEL_MANAGED_BY_VALUE, LABEL_SANDBOX_ID: "id",
                    LABEL_SANDBOX_NAME: "sb", LABEL_SANDBOX_WORKSPACE: "default"
                }
            },
            "spec": {"replicas": 0}
        }))
        .unwrap();
        let (_, sandbox) =
            sandbox_from_object_with_sandbox_runtime_readiness(&driver.client, None, "ns", stopped)
                .await
                .unwrap();
        let conditions = sandbox.status.unwrap().conditions;
        for (kind, status) in [("Ready", "False"), ("Suspended", "True")] {
            assert!(conditions.iter().any(|c| c.r#type == kind
                && c.status == status
                && c.reason == "NetworkPolicyDrift"
                && c.message.contains(NAMESPACE_WORKLOAD_POLICY_NAME)));
        }
    }

    #[tokio::test]
    async fn label_repair_never_masks_a_concurrent_enforcement_change() {
        const PATH: &str =
            "/apis/networking.k8s.io/v1/namespaces/ns/networkpolicies/openshell-sandbox-workloads";
        let fixture = KubernetesComputeDriver::new_for_test(KubernetesComputeConfig::default());
        let [expected, _] = fixture.sandbox_runtime_fences("ns", &SandboxRuntimeNames::new("id"));
        let mut stripped = expected.clone();
        stripped.metadata.labels = None;
        stripped.metadata.resource_version = Some("7".into());
        let mut widened = stripped.clone();
        widened.metadata.resource_version = Some("8".into());
        widened.spec.as_mut().unwrap().egress = Some(vec![NetworkPolicyEgressRule::default()]);
        let mut restored = expected.clone();
        restored.metadata.resource_version = Some("9".into());
        let owner: DynamicObject = serde_json::from_value(json!({
            "apiVersion": "agents.x-k8s.io/v1beta1",
            "kind": "Sandbox",
            "metadata": {
                "name": "sb",
                "uid": "sb-uid",
                "namespace": "ns",
                "resourceVersion": "5",
                "labels": { LABEL_SANDBOX_ID: "id" }
            },
            "spec": { "operatingMode": "Running" }
        }))
        .unwrap();
        for timing in ["before", "conflict", "after"] {
            let mut steps = Vec::new();
            if timing != "before" {
                steps.push((
                    Method::GET,
                    PATH,
                    kube_test_response(StatusCode::OK, json!(stripped)),
                ));
                let response = if timing == "conflict" {
                    kube_test_response(
                        StatusCode::CONFLICT,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure","code":409,"reason":"Conflict","message":"concurrent edit"}),
                    )
                } else {
                    kube_test_response(StatusCode::OK, json!(expected))
                };
                steps.push((Method::PUT, PATH, response));
            }
            let mut changed = widened.clone();
            if timing == "after" {
                changed
                    .metadata
                    .labels
                    .clone_from(&expected.metadata.labels);
            }
            steps.extend([
                (
                    Method::GET,
                    PATH,
                    kube_test_response(StatusCode::OK, json!(changed)),
                ),
                (
                    Method::PATCH,
                    "/apis/agents.x-k8s.io/v1beta1/namespaces/ns/sandboxes/sb",
                    kube_test_response(StatusCode::OK, json!(owner)),
                ),
                (
                    Method::PUT,
                    PATH,
                    kube_test_response(StatusCode::OK, json!(restored)),
                ),
            ]);
            let (driver, steps, bodies) =
                scripted_driver(KubernetesComputeConfig::default(), steps);
            let (tx, mut rx) = mpsc::channel(8);
            driver.policy_guard.activate(&tx);
            let policies = Api::<NetworkPolicy>::namespaced(driver.client.clone(), "ns");
            let sandboxes = KubernetesComputeDriver::agent_sandbox_api(
                driver.client.clone(),
                SANDBOX_VERSION_V1BETA1,
                "ns",
            );
            let scope = Scope {
                driver: &driver,
                ns: "ns",
                sandboxes: &sandboxes,
                policies: &policies,
                pending: &Pending::default(),
            };
            let mut budget = Budget::default();
            if timing != "before" {
                let result = scope.check(expected.clone(), &[&owner], &mut budget).await;
                assert_eq!(result.is_err(), timing == "conflict");
                assert_eq!(rx.len(), usize::from(timing == "after"));
            }
            scope
                .check(expected.clone(), &[&owner], &mut budget)
                .await
                .unwrap();
            assert!(steps.lock().unwrap().is_empty());
            let writes = bodies.lock().unwrap();
            let stop = &writes[writes.len() - 2];
            assert_eq!(stop["metadata"]["resourceVersion"], "5");
            assert_eq!(
                stop["metadata"]["annotations"][DRIFT],
                NAMESPACE_WORKLOAD_POLICY_NAME
            );
            assert_eq!(stop["spec"]["operatingMode"], "Suspended");
            let policy = writes.last().unwrap();
            assert_eq!(policy["metadata"]["resourceVersion"], "8");
            assert_eq!(policy["spec"], json!(expected.spec));
            let mut reasons = Vec::new();
            while let Ok(Ok(event)) = rx.try_recv() {
                let Some(watch_sandboxes_event::Payload::PlatformEvent(event)) = event.payload
                else {
                    panic!("expected platform event")
                };
                reasons.push(event.event.unwrap().reason);
            }
            assert!(reasons.ends_with(&[
                "NetworkPolicyDrift".to_string(),
                "NetworkPolicyRepaired".to_string()
            ]));
        }
    }
}
