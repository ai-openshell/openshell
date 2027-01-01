// SPDX-License-Identifier: Apache-2.0
//! Reconcile restart retries against the observed predecessor and the
//! workload selected by this launch, including a lost release response.

use super::stop_target::{bound_identity, changed, check, gateway_generation, supervisor_uid};
use super::*;

/// Stop retry intervals apply between observations. Bound the entire probe,
/// including Kubernetes requests and reconciliation, not just each read.
const RESTART_RESOLUTION_TIMEOUT: Duration = Duration::from_mins(2);

fn terminated(pod: &Pod) -> bool {
    matches!(
        pod.status.as_ref().and_then(|s| s.phase.as_deref()),
        Some("Succeeded" | "Failed")
    ) || workload_runtime_termination(pod).is_some()
}

fn live_pod(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.is_none() && !terminated(pod)
}

pub(super) fn workload_uid(object: &DynamicObject) -> Option<&str> {
    object
        .metadata
        .annotations
        .as_ref()?
        .get(ANNOTATION_SANDBOX_RUNTIME_WORKLOAD_UID)
        .map(String::as_str)
        .filter(|uid| !uid.is_empty())
}

pub(super) enum Decision {
    AlreadyRunning(String),
    Rotate(StopRuntimeTarget),
}

// A second Gateway may have completed the very same Start while the retry
// was in transit. Reuse that live binding. Only the expected predecessor
// may be stopped as part of a rotation.
pub(super) fn classify(
    object: &DynamicObject,
    sandbox_id: &str,
    requested: &str,
    expected: &str,
    pod: Option<&Pod>,
) -> Result<Decision, KubernetesDriverError> {
    let current = StopRuntimeTarget {
        sandbox_id: sandbox_id.to_owned(),
        generation: gateway_generation(object).ok_or_else(changed)?.to_owned(),
        runtime_identity: bound_identity(object).ok_or_else(changed)?,
    };
    check(object, Some(&current))?;
    let bound = pod
        .filter(|p| workload_uid(object).is_some_and(|uid| p.metadata.uid.as_deref() == Some(uid)));
    // The Gateway authorizes a later Start from the canonical process
    // result. The access plane may keep its Pod Running after that exit.
    // A fresh supervisor UID or route identifies every predecessor.
    if sandbox_runtime_bootstrap_in_progress(object)
        && (!matches!(
            sandbox_runtime_bootstrap_operation(object),
            Some("create" | "restart")
        ) || sandbox_runtime_bootstrap_phase(object)
            != Some(SandboxRuntimeBootstrapPhase::Released)
            || bound.is_none())
    {
        return Err(changed());
    }
    if current.generation == requested {
        if !sandbox_runtime_should_run(object) || !bound.is_some_and(live_pod) {
            return Err(changed());
        }
        return Ok(Decision::AlreadyRunning(current.runtime_identity));
    }
    if current.runtime_identity != expected {
        return Err(changed());
    }
    Ok(Decision::Rotate(current))
}

/// A workload alone cannot prove that a replay found a live dedicated
/// supervisor. Shared supervisors are identified by their bound route.
pub(super) async fn confirm_supervisor(
    pods: &Api<Pod>,
    object: &DynamicObject,
    sandbox_id: &str,
) -> Result<(), KubernetesDriverError> {
    if !matches!(
        supervisor_placement(object).map_err(|_| changed())?,
        SupervisorPlacement::Dedicated
    ) {
        return Ok(());
    }
    let names = SandboxRuntimeNames::new(&warm_pool::physical_resource_id(object, sandbox_id));
    let pod = tokio::time::timeout(KUBE_API_TIMEOUT, pods.get_opt(&names.supervisor_pod))
        .await
        .map_err(|_| KubernetesDriverError::Message("timed out reading the supervisor Pod".into()))?
        .map_err(KubernetesDriverError::from_kube)?
        .ok_or_else(changed)?;
    if !live_pod(&pod)
        || pod.metadata.uid.as_deref() != Some(supervisor_uid(object).ok_or_else(changed)?)
    {
        return Err(changed());
    }
    Ok(())
}

enum Release {
    Unlaunched,
    Confirmed(String),
}

impl KubernetesComputeDriver {
    // A failed response can mean either an incomplete launch or an already
    // released workload. Do not publish failure until we distinguish them.
    pub(super) async fn resolve_restart(
        &self,
        api: &AgentSandboxApi,
        original: &DynamicObject,
        sandbox_id: &str,
        generation: &str,
        gateway_generation: &str,
        failure: &KubernetesDriverError,
    ) -> Result<Option<String>, KubernetesDriverError> {
        let release_attempted = matches!(failure, KubernetesDriverError::RestartUnsettled);
        tokio::time::timeout(
            RESTART_RESOLUTION_TIMEOUT,
            self.inspect_restart(
                api,
                original,
                sandbox_id,
                generation,
                gateway_generation,
                release_attempted,
            ),
        )
        .await
        .map_err(|_| KubernetesDriverError::RestartUnsettled)?
    }

    /// Confirm a submitted start. Unlike a replay, this is allowed to
    /// acknowledge a short command that already exited. Nothing here can
    /// authorize rotating another runtime.
    async fn observe_release(
        &self,
        pods: &Api<Pod>,
        object: &DynamicObject,
        sandbox_id: &str,
        generation: &str,
        preparing: bool,
    ) -> Result<Release, KubernetesDriverError> {
        let Some(uid) = workload_uid(object) else {
            return if preparing {
                Ok(Release::Unlaunched)
            } else {
                Err(changed())
            };
        };
        let name = object.metadata.name.as_deref().ok_or_else(changed)?;
        let pod = tokio::time::timeout(KUBE_API_TIMEOUT, pods.get(name))
            .await
            .map_err(|_| KubernetesDriverError::Message("timed out reading workload".into()))?
            .map_err(KubernetesDriverError::from_kube)?;
        if pod.metadata.uid.as_deref() != Some(uid) {
            return Err(changed());
        }
        if preparing {
            // For a node launch we return success immediately after spawning
            // the deferred task. An error here necessarily preceded dispatch.
            let node_launch = self.config.supervisor_topology == Some(SupervisorTopology::Node)
                && matches!(
                    supervisor_placement(object)?,
                    SupervisorPlacement::Shared { .. }
                );
            if bootstrap_gate_present(&pod) == Some(true) || node_launch {
                return Ok(Release::Unlaunched);
            }
            // As in ordinary launch, gate removal commits the release. The
            // Gateway's readiness deadline owns image pull and scheduling.
        }
        if !sandbox_runtime_should_run(object) || bootstrap_gate_present(&pod) != Some(false) {
            return Err(changed());
        }
        let runtime_identity = bound_identity(object).ok_or_else(changed)?;
        check(
            object,
            Some(&StopRuntimeTarget {
                sandbox_id: sandbox_id.to_owned(),
                generation: generation.to_owned(),
                runtime_identity: runtime_identity.clone(),
            }),
        )?;
        if !terminated(&pod) {
            if !live_pod(&pod) {
                return Err(changed());
            }
            confirm_supervisor(pods, object, sandbox_id).await?;
        }
        Ok(Release::Confirmed(runtime_identity))
    }

    async fn inspect_restart(
        &self,
        api: &AgentSandboxApi,
        original: &DynamicObject,
        sandbox_id: &str,
        generation: &str,
        gateway_generation: &str,
        release_attempted: bool,
    ) -> Result<Option<String>, KubernetesDriverError> {
        let meta = &original.metadata;
        let ns = meta.namespace.as_deref().ok_or_else(changed)?;
        let name = meta.name.as_deref().ok_or_else(changed)?;
        let uid = meta.uid.as_deref().ok_or_else(changed)?;
        let pods = Api::<Pod>::namespaced(self.client.clone(), ns);
        // The Gateway retains this operation in its detached provisioning
        // worker. Its caller has a separate deadline. An unreachable API is
        // not evidence of rollback: keep the claim and retry bounded reads
        // until this generation is known, stopped, or superseded.
        let mut delay = STOP_INITIAL_POLL_INTERVAL;
        loop {
            let current = match tokio::time::timeout(KUBE_API_TIMEOUT, api.api.get(name)).await {
                Ok(Ok(row)) => row,
                Ok(Err(KubeError::Api(e))) if e.code == 404 => return Err(changed()),
                Ok(Err(KubeError::Api(e))) if matches!(e.code, 401 | 403) => {
                    return Err(KubernetesDriverError::RestartUnsettled);
                }
                _ => {
                    tokio::time::sleep(delay).await;
                    delay = next_stop_poll_interval(delay);
                    continue;
                }
            };
            if current.metadata.uid.as_deref() != Some(uid)
                || current.metadata.namespace.as_deref() != Some(ns)
                || current.metadata.deletion_timestamp.is_some()
            {
                return Err(changed());
            }
            if !sandbox_runtime_should_run(&current)
                && !sandbox_runtime_bootstrap_in_progress(&current)
                && sandbox_runtime_generation(&current).is_none()
            {
                // A clean record can precede the controller's observation of
                // the new generation. Use exactly the normal stop criteria,
                // including the v1alpha1 rule for absent conditions.
                let pod_name = current
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|annotations| annotations.get(SANDBOX_POD_NAME_ANNOTATION))
                    .map_or(name, String::as_str);
                let gone = kubernetes_sandbox_pod_is_gone(
                    &pods,
                    pod_name,
                    tokio::time::Instant::now() + KUBE_API_TIMEOUT,
                )
                .await
                .unwrap_or(false);
                if kubernetes_sandbox_stop_is_complete(&api.resource.version, &current, gone) {
                    return Ok(None);
                }
                tokio::time::sleep(delay).await;
                delay = next_stop_poll_interval(delay);
                continue;
            }
            if sandbox_runtime_generation(&current) != Some(generation) {
                return Err(changed());
            }
            let phase = sandbox_runtime_bootstrap_phase(&current);
            let launching = preparing(&current, uid, generation);
            if phase == Some(SandboxRuntimeBootstrapPhase::Suspending) {
                self.reconcile_sandbox_runtime_suspending(api, &current, sandbox_id, ns, name)
                    .await;
            } else if launching
                || phase == Some(SandboxRuntimeBootstrapPhase::Released)
                || !sandbox_runtime_bootstrap_in_progress(&current)
            {
                // Even a definitive rejection (for example a supervisor
                // quota error) must finish suspension before the Gateway
                // reads the result. Otherwise it can recover a rejected
                // Start as though the caller still wanted it to run.
                let release = if launching && !release_attempted {
                    Ok(Release::Unlaunched)
                } else {
                    self.observe_release(&pods, &current, sandbox_id, gateway_generation, launching)
                        .await
                };
                match release {
                    Ok(Release::Unlaunched) => {
                        // The suspension patch includes this exact revision.
                        self.suspend_sandbox_runtime_after_dependency_failure(api, &current)
                            .await;
                    }
                    Ok(Release::Confirmed(identity)) => {
                        if !launching {
                            return Ok(Some(identity));
                        }
                        match mark_generation_released(
                            &api.api,
                            name,
                            uid,
                            workload_uid(&current).ok_or_else(changed)?,
                            Some(generation),
                        )
                        .await
                        {
                            Ok(()) => return Ok(Some(identity)),
                            // If the response was lost, the next fresh read
                            // distinguishes Released from a superseded launch.
                            Err(KubernetesDriverError::Message(_)) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Err(KubernetesDriverError::Message(_)) => {}
                    Err(e) => return Err(e),
                }
            } else {
                return Err(changed());
            }
            tokio::time::sleep(delay).await;
            delay = next_stop_poll_interval(delay);
        }
    }
}

/// No workload has been launched at this point. Even a lost claim
/// response can only leave a Preparing object for the reconciler to reap.
/// It must not strand an unconfirmed launch at the Gateway.
pub(super) async fn claim(
    api: &Api<DynamicObject>,
    name: &str,
    original: &DynamicObject,
    generation: &str,
) -> Result<(), KubernetesDriverError> {
    patch_dynamic_object_if(api, name, |current, version| {
        can_claim(original, current)
            .then(|| sandbox_runtime_restart_begin_patch(version, generation))
    })
    .await?
    .map(drop)
    .ok_or_else(changed)
}

pub(super) fn can_claim(original: &DynamicObject, current: &DynamicObject) -> bool {
    // Retry benign status updates, never a changed resource or lifecycle.
    current.metadata.uid.is_some()
        && current.metadata.uid == original.metadata.uid
        && current.metadata.generation == original.metadata.generation
        && current.metadata.deletion_timestamp.is_none()
        && current
            .metadata
            .resource_version
            .as_deref()
            .is_some_and(|v| !v.is_empty())
        && !sandbox_runtime_bootstrap_in_progress(current)
        && !sandbox_runtime_should_run(current)
        && sandbox_runtime_generation(current) == sandbox_runtime_generation(original)
        && supervisor_uid(current) == supervisor_uid(original)
        && supervisor_placement(current).ok() == supervisor_placement(original).ok()
}

pub(super) fn preparing(object: &DynamicObject, resource_uid: &str, generation: &str) -> bool {
    object.metadata.uid.as_deref() == Some(resource_uid)
        && sandbox_runtime_bootstrap_in_progress(object)
        && sandbox_runtime_bootstrap_operation(object) == Some("restart")
        && sandbox_runtime_bootstrap_phase(object) == Some(SandboxRuntimeBootstrapPhase::Preparing)
        && sandbox_runtime_generation(object) == Some(generation)
}
