// SPDX-License-Identifier: Apache-2.0

//! A high-availability pool of shared supervisors (`supervisor_topology =
//! "gateway"` with two or more replicas).
//!
//! Killing the supervisor Pod that owns a sandbox instance, abruptly so it
//! cannot announce that it is leaving, moves the instance to another pool
//! member once its membership expires, and that member adopts the running
//! workload. The workload Pod, runtime generation, main process, and the
//! process's in-memory state survive; exec and policy-mediated networking work
//! again; and a sandbox on another member keeps running and answering
//! throughout, under the same owner.
//!
//! The pool sits behind `OPENSHELL_TEST_GATEWAY_REPLICAS` gateway replicas
//! sharing a database. Every pool sandbox's session runs on the replica
//! serving its supervisor at start and after a gateway crash, a gateway
//! rolling restart, and a supervisor crash; exec reaches every sandbox after
//! each step. Supervisors that restart, and those of a gateway that stops,
//! spread evenly across the gateways.
//!
//! The tests kill and restart the release's Pods, so they run only against a
//! disposable gateway, one at a time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::{AsyncBufReadExt as _, StreamExt as _};
use kube_support::k8s_openapi::api::core::v1::{Pod, Secret, Service};
use kube_support::kube::api::{DeleteParams, ListParams, LogParams};
use kube_support::shared_supervisor::{
    EXEC_PROBE_TIMEOUT, GATEWAY_SELECTOR, HostEndpoint, SUPERVISOR_CONTAINER, counts_past, create,
    gateway_log_lines, generation, is_takeover, kill_abruptly, main_process, owner_of, policy,
    supervisor_pods, try_call_host, wait_for_owner, wait_until_attached,
};
use kube_support::{Cluster, KubeResultExt as _, Steps, gateway_replicas};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions as _, Row as _};
use testkit::{Context, Error, Poll, Result, ResultExt as _, Sandbox, poll_until, with_deadline};

fn main() -> std::process::ExitCode {
    testkit::main()
}

/// Bound on the takeover: membership expiry, a reconciliation pass, the
/// replacement's startup, and the CLI's own retries.
const RECOVERY_DEADLINE: Duration = Duration::from_mins(3);
/// Sandboxes created, at most, until two land on different members. The ring
/// places each sandbox by its random server-assigned ID, so placements can
/// cluster on one member for many sandboxes in a row; the bound must not
/// assume they alternate (eight in a row on one member was seen live).
const PLACEMENT_ATTEMPTS: usize = 32;
/// A member that announces it is leaving is drained within a reconciliation
/// pass (2 s); an abruptly lost member is taken over only once its record
/// expires (15 s TTL, refreshed every 2 s). A move this late cannot come from
/// a leave.
const EXPIRY_EVIDENCE: Duration = Duration::from_secs(10);
/// What a supervisor logs as it begins to leave the pool.
const LEAVING: &str = "pool member is leaving";

/// Lines a supervisor Pod logs from its start until its container ends.
struct FollowedLogs {
    lines: Arc<Mutex<Vec<String>>>,
    ended: tokio::sync::oneshot::Receiver<()>,
    task: tokio::task::JoinHandle<()>,
}

impl FollowedLogs {
    /// Follow `pod`'s supervisor log, once it shows the admission of `route`.
    async fn start(cluster: &Cluster, pod: &str, route: &str) -> Result<Self> {
        let stream = cluster
            .api::<Pod>()
            .log_stream(
                pod,
                &LogParams {
                    container: Some(SUPERVISOR_CONTAINER.to_string()),
                    follow: true,
                    ..LogParams::default()
                },
            )
            .await
            .kube_context(format!("follow the supervisor log of {pod}"))?;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let (end, ended) = tokio::sync::oneshot::channel();
        let collected = lines.clone();
        let task = tokio::spawn(async move {
            let mut reader = Box::pin(stream).lines();
            while let Some(Ok(line)) = reader.next().await {
                collected.lock().unwrap().push(line);
            }
            let _ = end.send(());
        });
        let logs = Self { lines, ended, task };
        poll_until(
            &format!("{pod}'s followed log to show {route}"),
            Duration::from_secs(30),
            Duration::from_millis(200),
            async || {
                Ok(if logs.any(|line| line.contains(route)) {
                    Poll::Ready(())
                } else {
                    Poll::Pending(String::new())
                })
            },
        )
        .await?;
        Ok(logs)
    }

    fn any(&self, matches: impl Fn(&str) -> bool) -> bool {
        self.lines.lock().unwrap().iter().any(|line| matches(line))
    }

    /// Everything logged, once the container ended.
    async fn ended(mut self, pod: &str) -> Result<Vec<String>> {
        with_deadline(
            &format!("{pod}'s log to end after the kill"),
            Duration::from_secs(30),
            async {
                let _ = (&mut self.ended).await;
                Ok(())
            },
        )
        .await?;
        Ok(self.lines.lock().unwrap().clone())
    }
}

impl Drop for FollowedLogs {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Abruptly killing the supervisor Pod that owns a sandbox moves the sandbox
/// to another member once its record expires, which adopts the running
/// workload; a sandbox on the surviving member is untouched.
#[testkit::test]
async fn losing_a_supervisor_pod_moves_its_sandboxes_without_restarting_them(
    cx: &mut Context,
) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    let members = supervisor_pods(&cluster).await?;
    testkit::ensure!(
        members.len() >= 2,
        "the supervisor pool needs at least two running members: {members:?}"
    );
    let mut steps = Steps::start();
    wait_until_attached(&cluster, &members).await?;
    steps.done("supervisors attach");
    let endpoint = HostEndpoint::start().await?;
    let policy = policy(endpoint.port);

    // Two sandboxes on different members: create until the pool spreads one
    // away from the first, and remove the extra ones.
    let first = create(cx, "first", policy.clone()).await?;
    let first_generation = generation(&cluster, first.name()).await?;
    let first_owner = wait_for_owner(&cluster, &first_generation.route).await?;
    let mut extras = Vec::new();
    let mut placed = None;
    for attempt in 0..PLACEMENT_ATTEMPTS {
        let candidate = create(cx, &format!("c{attempt}"), policy.clone()).await?;
        let candidate_generation = generation(&cluster, candidate.name()).await?;
        let candidate_owner = wait_for_owner(&cluster, &candidate_generation.route).await?;
        if candidate_owner == first_owner {
            extras.push(candidate);
        } else {
            placed = Some((candidate, candidate_generation, candidate_owner));
            break;
        }
    }
    for extra in extras {
        extra.delete().await?;
    }
    let (second, second_generation, second_owner) = placed.ok_or_else(|| {
        Error::msg(format!(
            "the pool placed {} sandboxes on {first_owner} alone; members: {members:?}",
            PLACEMENT_ATTEMPTS + 1
        ))
    })?;
    steps.done(&format!(
        "{} on {first_owner}, {} on {second_owner}",
        first.name(),
        second.name()
    ));
    let reply = try_call_host(&first, endpoint.port).await?;
    testkit::ensure!(
        reply == "HA_OK",
        "{} reached the host endpoint: {reply}",
        first.name()
    );
    let before = main_process(&first).await.context("main process before")?;
    let second_before = main_process(&second)
        .await
        .context("second main process before")?;

    // The owner is lost abruptly: its supervisor is killed without a chance
    // to announce that it is leaving or to hand anything over.
    let victim_logs = FollowedLogs::start(&cluster, &first_owner, &first_generation.route).await?;
    let killed_at = tokio::time::Instant::now();
    let killed = kill_abruptly(&cluster, &first_owner).await?;
    steps.done(&format!("supervisor {first_owner} killed: {killed}"));

    // The sandbox on the surviving member keeps answering, and counting,
    // while the other is recovered.
    let during = main_process(&second)
        .await
        .context("a sandbox of the surviving member answers during the failover")?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let later = main_process(&second).await.context("still answering")?;
    testkit::ensure!(
        during.pid == later.pid,
        "the surviving member's main process was restarted: {during:?} then {later:?}"
    );
    testkit::ensure!(
        later.counter > during.counter,
        "the surviving member's workload must keep running: {during:?} then {later:?}"
    );

    // The route moves only once the lost member's record expires, which a
    // leaving member would not wait for.
    let moved_after = poll_until(
        &format!("another member to admit {}", first.name()),
        RECOVERY_DEADLINE,
        Duration::from_millis(500),
        async || {
            Ok(match owner_of(&cluster, &first_generation.route).await? {
                Some(owner) if owner != first_owner => Poll::Ready(killed_at.elapsed()),
                owner => Poll::Pending(format!("owner {owner:?}")),
            })
        },
    )
    .await?;
    steps.done(&format!("another member admits {}", first.name()));
    // The cause is the member's failure, not a leave: the lost supervisor
    // logged nothing about leaving before it died, a gateway took the route
    // over from it, and the move waited for its record to expire.
    let victim_lines = victim_logs.ended(&first_owner).await?;
    let left = victim_lines
        .iter()
        .filter(|line| line.contains(LEAVING))
        .collect::<Vec<_>>();
    testkit::ensure!(
        left.is_empty(),
        "{first_owner} announced that it was leaving, so the kill ({killed}) was not abrupt: {left:?}"
    );
    // The gateway names the cause it saw: the member had no live record,
    // not a leaving flag or a restarted process.
    let takeover = gateway_log_lines(&cluster, &first_generation.route).await?;
    testkit::ensure!(
        takeover.iter().any(|line| is_takeover(
            line,
            &first_generation.route,
            &first_owner,
            "expired"
        )),
        "no gateway took {} over from {first_owner} because its record expired: {takeover:?}",
        first_generation.route
    );
    testkit::ensure!(
        moved_after >= EXPIRY_EVIDENCE,
        "{} moved {moved_after:?} after the kill, sooner than its member's record could expire",
        first.name()
    );

    // The lost owner's sandbox comes back through its new owner.
    let after = poll_until(
        &format!("{} to be recovered", first.name()),
        RECOVERY_DEADLINE,
        Duration::from_secs(2),
        async || {
            Ok(match main_process(&first).await {
                Ok(after) => Poll::Ready(after),
                Err(error) => Poll::Pending(error.to_string()),
            })
        },
    )
    .await?;
    steps.done(&format!("{} recovered", first.name()));

    // Same Pod, same generation, same process: the workload was adopted, not
    // restarted, and keeps counting on from the state that lives only in its
    // memory.
    let first_now = generation(&cluster, first.name()).await?;
    testkit::ensure!(
        first_now == first_generation,
        "{} changed generation: {first_generation:?} became {first_now:?}",
        first.name()
    );
    testkit::ensure!(
        after.pid == before.pid,
        "the main process was restarted: {before:?} became {after:?}"
    );
    testkit::ensure!(
        after.start_ticks == before.start_ticks,
        "a new process reused the main process's PID: {before:?} became {after:?}"
    );
    let after = counts_past(&first, &before).await?;
    let new_owner = wait_for_owner(&cluster, &first_generation.route).await?;
    testkit::ensure!(
        new_owner != first_owner,
        "the lost Pod {first_owner} cannot own the route"
    );

    // Mediated networking works again through the replacement's policy, and
    // the workload is running again.
    let reply = try_call_host(&first, endpoint.port).await?;
    testkit::ensure!(
        reply == "HA_OK",
        "{} reached the host endpoint: {reply}",
        first.name()
    );
    counts_past(&first, &after).await?;

    // The other sandbox is still its original process, under its original
    // owner.
    let second_now = generation(&cluster, second.name()).await?;
    testkit::ensure!(
        second_now == second_generation,
        "{} changed generation: {second_generation:?} became {second_now:?}",
        second.name()
    );
    let still = wait_for_owner(&cluster, &second_generation.route).await?;
    testkit::ensure!(
        still == second_owner,
        "the surviving member's sandbox must not move: {second_owner} became {still}"
    );
    let reply = try_call_host(&second, endpoint.port).await?;
    testkit::ensure!(
        reply == "HA_OK",
        "{} reached the host endpoint: {reply}",
        second.name()
    );
    let second_after = counts_past(&second, &second_before).await?;
    testkit::ensure!(
        second_after.start_ticks == second_before.start_ticks,
        "a new process reused the surviving main process's PID: {second_before:?} became {second_after:?}"
    );
    Ok(())
}

const SANDBOXES: usize = 4;
const SETTLE_DEADLINE: Duration = Duration::from_mins(3);
/// The PostgreSQL fixture the gateway replicas share
/// (`tests/support/kube/fixtures/postgres.yaml`).
const POSTGRES: &str = "openshell-e2e-postgres";
const POSTGRES_CREDENTIALS: &str = "openshell-e2e-postgres-credentials";
/// Each granted pool sandbox's route with its owning member, the replica
/// serving that member's stream, and the replica owning the sandbox's session.
const TREE: &str = "\
WITH io AS (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_instance_owner'),
     pm AS (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_pool_member'),
     so AS (SELECT substring(id FROM 'supervisor-owner:(.*)') AS sandbox_id,
                   convert_from(payload, 'UTF8')::json AS p FROM objects
            WHERE object_type = 'supervisor_session_owner')
SELECT io.p->>'route', io.p->>'member_id', coalesce(pm.p->>'gateway_replica', ''),
       coalesce(so.p->>'owner_replica_id', '')
FROM io LEFT JOIN pm ON pm.p->>'member_id' = io.p->>'member_id'
LEFT JOIN so ON so.sandbox_id = io.p->>'sandbox_id'
WHERE io.p->>'phase' = 'granted'";
const HOMES: &str = "\
SELECT p->>'member_id', p->>'gateway_replica'
FROM (SELECT convert_from(payload, 'UTF8')::json AS p FROM objects
      WHERE object_type = 'supervisor_pool_member') pm";

#[derive(Debug)]
struct Branch {
    member: String,
    supervisor_gateway: String,
    session_gateway: String,
}

/// The gateway's database, reached through its Service's cluster IP from
/// the test host, which runs on the cluster's node.
async fn database(cluster: &Cluster) -> Result<sqlx::PgConnection> {
    let service = cluster
        .get_in::<Service>(cluster.namespace(), POSTGRES)
        .await?;
    let ip = service
        .spec
        .and_then(|spec| spec.cluster_ip)
        .filter(|ip| ip != "None")
        .ok_or_else(|| Error::msg(format!("Service {POSTGRES} has no cluster IP")))?;
    let secret = cluster
        .get_in::<Secret>(cluster.namespace(), POSTGRES_CREDENTIALS)
        .await?;
    let password = secret
        .data
        .as_ref()
        .and_then(|data| data.get("password"))
        .map(|password| String::from_utf8_lossy(&password.0).into_owned())
        .ok_or_else(|| Error::msg(format!("Secret {POSTGRES_CREDENTIALS} has no password")))?;
    let options = PgConnectOptions::new()
        .host(&ip)
        .port(5432)
        .username("openshell")
        .password(&password)
        .database("openshell");
    with_deadline(
        &format!("connect to PostgreSQL at {ip}"),
        Duration::from_secs(30),
        async {
            options
                .connect()
                .await
                .map_err(|error| Error::msg(format!("connect to PostgreSQL at {ip}: {error}")))
        },
    )
    .await
}

/// Run `query`, whose columns are all text, and return its rows.
async fn rows(cluster: &Cluster, query: &'static str) -> Result<Vec<Vec<String>>> {
    let mut connection = database(cluster).await?;
    let rows = sqlx::query(query)
        .fetch_all(&mut connection)
        .await
        .map_err(|error| Error::msg(format!("query the gateway's database: {error}")))?;
    rows.iter()
        .map(|row| {
            (0..row.len())
                .map(|index| {
                    row.try_get::<Option<String>, _>(index)
                        .map(Option::unwrap_or_default)
                        .map_err(|error| Error::msg(format!("read column {index}: {error}")))
                })
                .collect()
        })
        .collect()
}

async fn tree(cluster: &Cluster, routes: &[String]) -> Result<Vec<Branch>> {
    Ok(rows(cluster, TREE)
        .await?
        .into_iter()
        .filter_map(|row| {
            let [route, member, supervisor_gateway, session_gateway] =
                <[String; 4]>::try_from(row).ok()?;
            routes.contains(&route).then_some(Branch {
                member,
                supervisor_gateway,
                session_gateway,
            })
        })
        .collect())
}

/// Wait until the session of every sandbox on `routes` runs on its
/// supervisor's replica and no record names a `gone` gateway or supervisor Pod.
async fn assert_tree(
    cluster: &Cluster,
    step: &str,
    routes: &[String],
    gone: &[String],
) -> Result<Vec<Branch>> {
    poll_until(
        &format!("{step}: sessions to settle on their supervisor's gateway"),
        SETTLE_DEADLINE,
        Duration::from_secs(2),
        async || {
            let last = tree(cluster, routes).await?;
            let settled = last.len() == routes.len()
                && last.iter().all(|branch| {
                    !branch.session_gateway.is_empty()
                        && branch.session_gateway == branch.supervisor_gateway
                        && !gone.contains(&branch.member)
                        && !gone.contains(&branch.session_gateway)
                });
            Ok(if settled {
                Poll::Ready(last)
            } else if last.is_empty() {
                Poll::Pending(format!(
                    "no pool records for {routes:?}; TREE may not match the gateway's `objects` schema"
                ))
            } else {
                Poll::Pending(format!("{last:#?}"))
            })
        },
    )
    .await
}

/// Exec reaches every one of `sandboxes`, retrying while the gateways and
/// supervisors settle.
async fn assert_exec(step: &str, sandboxes: &[Sandbox]) -> Result {
    for sandbox in sandboxes {
        poll_until(
            &format!("{step}: exec into {}", sandbox.name()),
            SETTLE_DEADLINE,
            Duration::from_secs(2),
            async || {
                let probe = with_deadline(
                    &format!("exec into {}", sandbox.name()),
                    EXEC_PROBE_TIMEOUT,
                    async { sandbox.exec(["true"]).await?.success() },
                )
                .await;
                Ok(match probe {
                    Ok(_) => Poll::Ready(()),
                    Err(error) => Poll::Pending(error.to_string()),
                })
            },
        )
        .await?;
    }
    Ok(())
}

/// Names of the live gateway Pods.
async fn gateway_pods(cluster: &Cluster) -> Result<Vec<String>> {
    Ok(cluster
        .api::<Pod>()
        .list(&ListParams::default().labels(GATEWAY_SELECTOR))
        .await
        .kube_context("list gateway Pods")?
        .items
        .into_iter()
        .filter(|pod| pod.metadata.deletion_timestamp.is_none())
        .filter_map(|pod| pod.metadata.name)
        .collect())
}

async fn require_gateway_replicas(cluster: &Cluster) -> Result {
    let replicas = gateway_replicas()?;
    let pods = gateway_pods(cluster).await?;
    testkit::ensure!(
        pods.len() == replicas,
        "the environment runs {replicas} gateway replicas: {pods:?}"
    );
    Ok(())
}

async fn delete_pod(cluster: &Cluster, pod: &str, params: &DeleteParams) -> Result {
    cluster
        .api::<Pod>()
        .delete(pod, params)
        .await
        .kube_context(format!("delete Pod {pod}"))?;
    Ok(())
}

fn supervisor_deployment(cluster: &Cluster) -> String {
    format!("{}-supervisor", cluster.release())
}

/// Wait until every live supervisor streams to a live gateway and no gateway
/// serves more than its even share.
async fn assert_spread(cluster: &Cluster, step: &str) -> Result {
    poll_until(
        &format!("{step}: supervisors to spread across gateways"),
        SETTLE_DEADLINE,
        Duration::from_secs(2),
        async || {
            let members = supervisor_pods(cluster).await?;
            let gateways = gateway_pods(cluster).await?;
            let last = rows(cluster, HOMES)
                .await?
                .into_iter()
                .filter_map(|row| <[String; 2]>::try_from(row).ok())
                .filter(|[member, _]| members.contains(member))
                .map(|[member, gateway]| (member, gateway))
                .collect::<BTreeMap<_, _>>();
            let cap = members.len().div_ceil(gateways.len().max(1));
            Ok(
                if last.len() == members.len()
                    && gateways
                        .iter()
                        .all(|gateway| last.values().filter(|home| *home == gateway).count() <= cap)
                    && last.values().all(|home| gateways.contains(home))
                {
                    Poll::Ready(())
                } else {
                    Poll::Pending(format!("{last:#?}"))
                },
            )
        },
    )
    .await
}

/// Restarted supervisors, and those of a gateway that restarts, spread
/// evenly across the gateway replicas.
#[testkit::test]
async fn supervisors_spread_evenly_across_gateways(_cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    require_gateway_replicas(&cluster).await?;
    let mut steps = Steps::start();
    // A supervisor that restarts picks the first gateway along the ring
    // below its even share, so restarting each in turn spreads them.
    let members = supervisor_pods(&cluster).await?;
    for pod in &members {
        delete_pod(&cluster, pod, &DeleteParams::default()).await?;
        let replaced = poll_until(
            &format!("{pod} to be replaced"),
            SETTLE_DEADLINE,
            Duration::from_secs(2),
            async || {
                let live = supervisor_pods(&cluster).await?;
                Ok(if live.len() == members.len() && !live.contains(pod) {
                    Poll::Ready(live)
                } else {
                    Poll::Pending(format!("{live:?}"))
                })
            },
        )
        .await?;
        steps.done(&format!(
            "delete supervisor {pod} and wait for its replacement"
        ));
        wait_until_attached(&cluster, &replaced).await?;
        steps.done("replacement supervisors attach");
    }
    cluster
        .wait_for_rollout(&supervisor_deployment(&cluster))
        .await?;
    assert_spread(&cluster, "supervisor restarts").await?;
    steps.done("supervisors spread after their restarts");

    // A stopping gateway hands its supervisors to the others the same way.
    cluster.restart_deployment(cluster.release()).await?;
    cluster.wait_for_rollout(cluster.release()).await?;
    steps.done("gateway rolling restart");
    assert_spread(&cluster, "gateway rolling restart").await?;
    steps.done("supervisors spread after the gateway restart");
    Ok(())
}

/// Each pool sandbox's session runs on the gateway replica serving its
/// supervisor, and exec reaches it, after a gateway crash, a gateway rolling
/// restart, and a supervisor crash.
#[testkit::test]
async fn pool_sessions_follow_their_supervisors_gateway(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    let cluster = Cluster::from_env().await?;
    require_gateway_replicas(&cluster).await?;
    let mut steps = Steps::start();
    wait_until_attached(&cluster, &supervisor_pods(&cluster).await?).await?;
    steps.done("supervisors attach");

    let mut sandboxes = Vec::new();
    for index in 0..SANDBOXES {
        sandboxes.push(
            cx.sandbox(&format!("s{index}"))
                .command(["sleep", "infinity"])
                .create_ready()
                .await?,
        );
    }
    let mut routes = Vec::new();
    for sandbox in &sandboxes {
        routes.push(generation(&cluster, sandbox.name()).await?.route);
    }
    steps.done("sandboxes ready");
    let branches = assert_tree(&cluster, "start", &routes, &[]).await?;
    assert_exec("start", &sandboxes).await?;
    steps.done("sessions checked at start");

    let force = DeleteParams::default().grace_period(0);
    let crashed = vec![branches[0].supervisor_gateway.clone()];
    delete_pod(&cluster, &crashed[0], &force).await?;
    cluster.wait_for_rollout(cluster.release()).await?;
    steps.done("gateway crash and rollout");
    assert_tree(&cluster, "gateway crash", &routes, &crashed).await?;
    assert_exec("gateway crash", &sandboxes).await?;
    steps.done("sessions checked after the gateway crash");

    let restarted = gateway_pods(&cluster).await?;
    cluster.restart_deployment(cluster.release()).await?;
    cluster.wait_for_rollout(cluster.release()).await?;
    steps.done("gateway rolling restart");
    let branches = assert_tree(&cluster, "gateway rolling restart", &routes, &restarted).await?;
    assert_exec("gateway rolling restart", &sandboxes).await?;
    steps.done("sessions checked after the gateway rolling restart");

    let crashed = vec![branches[0].member.clone()];
    delete_pod(&cluster, &crashed[0], &force).await?;
    cluster
        .wait_for_rollout(&supervisor_deployment(&cluster))
        .await?;
    steps.done("supervisor crash and rollout");
    assert_tree(&cluster, "supervisor crash", &routes, &crashed).await?;
    assert_exec("supervisor crash", &sandboxes).await?;
    steps.done("sessions checked after the supervisor crash");
    Ok(())
}
