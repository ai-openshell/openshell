// SPDX-License-Identifier: Apache-2.0

//! Security findings from each instance's runtime (VMM) metrics.
//!
//! A backend that configures runtime telemetry (see
//! [`NodeBackend::runtime_telemetry`]) has its VMM write one JSON metrics
//! object per line to a named pipe, and its warnings and errors to a small
//! log. The node drains each running instance's pipe on its maintenance tick,
//! and once more when it observes the instance exit, so the line a VMM
//! flushes just before a fatal exit is not lost.
//!
//! A fixed set of counters marks a VMM that hit its seccomp filter, crashed,
//! panicked, or failed to run a vCPU. These are what a guest trying to break
//! out through the VMM would trip. When one is non-zero, the node emits an
//! OCSF Detection Finding [2004] attributed to the instance: `device.uid` is
//! the instance id (the id the runtime gives the VM), `device.container`
//! names the sandbox. The finding carries the counters and the last few lines
//! of the VMM log (which name the offending syscall for a seccomp fault).
//!
//! Both files are written by the runtime process, which may be the very
//! thing that was compromised, so their contents are treated as untrusted:
//! only known counters are read, partial or oversized lines are dropped, and
//! the log tail is bounded and stripped of control characters.
//!
//! Findings are bounded per instance: each fatal counter is reported at most
//! once per instance, and repeatable counters at most once per
//! [`REPEAT_COOLDOWN_MS`], with the withheld windows counted.
//!
//! [`NodeBackend::runtime_telemetry`]: openshell_sandboxd_backend_interface::NodeBackend::runtime_telemetry

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use openshell_ocsf::{
    ActionId, ActivityId, ConfidenceId, Container, DetectionFindingBuilder, Device, DispositionId,
    EventContext, EventOrigin, FindingInfo, OcsfEvent, Product, SeverityId,
};
use openshell_sandboxd_backend_interface::RuntimeTelemetry;
use serde_json::json;
use tracing::debug;

/// Product name stamped into `metadata.product`.
pub const PRODUCT_NAME: &str = "OpenShell Sandboxd";

/// Minimum spacing of findings for one instance's repeatable counters.
pub const REPEAT_COOLDOWN_MS: i64 = 10 * 60 * 1000;

/// A metrics line longer than this is dropped rather than buffered.
const MAX_LINE_BYTES: usize = 256 * 1024;

/// How much of the end of the runtime log a finding quotes.
const LOG_TAIL_BYTES: u64 = 4096;
const LOG_TAIL_LINES: usize = 5;
const LOG_LINE_CHARS: usize = 512;

/// Whether a counter can only fire once in an instance's life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterKind {
    /// Set as the runtime dies (seccomp violation, fatal signal, panic).
    Fatal,
    /// Counts errors the runtime survives; each metrics line carries the
    /// increase since the previous line.
    Repeatable,
}

/// One runtime metric the node treats as a security signal.
#[derive(Debug)]
pub struct Counter {
    /// Dotted path in the metrics object, e.g. `seccomp.num_faults`.
    pub name: &'static str,
    pub kind: CounterKind,
    /// What a non-zero value means, for the finding description.
    pub meaning: &'static str,
}

/// Counters watched on every metrics line. The names are Firecracker's.
pub const WATCHED: &[Counter] = &[
    Counter {
        name: "seccomp.num_faults",
        kind: CounterKind::Fatal,
        meaning: "the VMM made a system call its seccomp filter forbids",
    },
    Counter {
        name: "signals.sigsegv",
        kind: CounterKind::Fatal,
        meaning: "the VMM crashed with SIGSEGV",
    },
    Counter {
        name: "signals.sigbus",
        kind: CounterKind::Fatal,
        meaning: "the VMM crashed with SIGBUS",
    },
    Counter {
        name: "signals.sigill",
        kind: CounterKind::Fatal,
        meaning: "the VMM executed an illegal instruction",
    },
    Counter {
        name: "vmm.panic_count",
        kind: CounterKind::Fatal,
        meaning: "the VMM panicked",
    },
    Counter {
        name: "vcpu.failures",
        kind: CounterKind::Repeatable,
        meaning: "a vCPU run loop reported errors",
    },
];

/// The instance a pipe belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceFacts {
    pub instance_id: String,
    pub sandbox_id: String,
    pub generation: String,
}

/// Watched counters with a non-zero value on one metrics line.
#[must_use]
pub fn nonzero_counters(line: &serde_json::Value) -> Vec<(&'static Counter, u64)> {
    WATCHED
        .iter()
        .filter_map(|counter| {
            let value = counter
                .name
                .split('.')
                .try_fold(line, |value, key| value.get(key))?
                .as_u64()?;
            (value > 0).then_some((counter, value))
        })
        .collect()
}

#[derive(Default)]
struct InstanceState {
    pipe: Option<File>,
    pending: Vec<u8>,
    /// Discarding the rest of an oversized line.
    skipping: bool,
    /// Fatal counters already reported.
    reported: BTreeSet<&'static str>,
    last_repeat_ms: Option<i64>,
    /// Repeatable increases withheld by the cooldown, and in how many passes.
    withheld: BTreeMap<&'static str, u64>,
    withheld_passes: u64,
}

impl InstanceState {
    /// Append whatever the runtime has written, without blocking.
    fn read_available(&mut self, metrics: &Path) {
        if self.pipe.is_none() {
            match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(metrics)
            {
                Ok(pipe) => self.pipe = Some(pipe),
                Err(error) => {
                    debug!(path = %metrics.display(), %error, "runtime metrics are not readable yet");
                    return;
                }
            }
        }
        let Some(pipe) = self.pipe.as_mut() else {
            return;
        };
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            match pipe.read(&mut buffer) {
                // No writer at the moment; keep the pipe for later lines.
                Ok(0) => break,
                Ok(read) => self.pending.extend_from_slice(&buffer[..read]),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) => {
                    debug!(path = %metrics.display(), %error, "reading runtime metrics failed");
                    self.pipe = None;
                    break;
                }
            }
        }
    }

    /// Complete lines received so far, dropping any oversized one.
    fn take_lines(&mut self) -> Vec<Vec<u8>> {
        let mut lines = Vec::new();
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line = self.pending.drain(..=end).collect::<Vec<_>>();
            if std::mem::take(&mut self.skipping) {
                continue;
            }
            lines.push(line);
        }
        if self.pending.len() > MAX_LINE_BYTES {
            self.pending.clear();
            self.skipping = true;
        }
        lines
    }
}

/// Per-instance readers of runtime telemetry.
#[derive(Default)]
pub struct RuntimeTelemetryReader {
    instances: HashMap<String, InstanceState>,
}

impl RuntimeTelemetryReader {
    /// Read everything `instance`'s runtime wrote since the last pass and
    /// return the finding it warrants, if any.
    pub fn poll(
        &mut self,
        node_name: &str,
        instance: &InstanceFacts,
        paths: &RuntimeTelemetry,
        now_ms: i64,
    ) -> Option<OcsfEvent> {
        let state = self
            .instances
            .entry(instance.instance_id.clone())
            .or_default();
        state.read_available(&paths.metrics);
        let mut fatal = BTreeMap::new();
        let mut repeatable = BTreeMap::<&'static str, u64>::new();
        for line in state.take_lines() {
            let Ok(line) = serde_json::from_slice::<serde_json::Value>(&line) else {
                continue;
            };
            for (counter, value) in nonzero_counters(&line) {
                match counter.kind {
                    CounterKind::Fatal => {
                        if state.reported.insert(counter.name) {
                            fatal.insert(counter.name, value);
                        }
                    }
                    CounterKind::Repeatable => {
                        let total = repeatable.entry(counter.name).or_default();
                        *total = total.saturating_add(value);
                    }
                }
            }
        }
        let mut withheld_passes = 0;
        if !repeatable.is_empty() {
            let cooling = state
                .last_repeat_ms
                .is_some_and(|last| now_ms - last < REPEAT_COOLDOWN_MS);
            if cooling && fatal.is_empty() {
                for (name, value) in std::mem::take(&mut repeatable) {
                    let total = state.withheld.entry(name).or_default();
                    *total = total.saturating_add(value);
                }
                state.withheld_passes += 1;
            } else {
                for (name, value) in std::mem::take(&mut state.withheld) {
                    let total = repeatable.entry(name).or_default();
                    *total = total.saturating_add(value);
                }
                withheld_passes = std::mem::take(&mut state.withheld_passes);
                state.last_repeat_ms = Some(now_ms);
            }
        }
        if fatal.is_empty() && repeatable.is_empty() {
            return None;
        }
        let mut counters = fatal.clone();
        counters.extend(repeatable);
        Some(finding(
            node_name,
            instance,
            &counters,
            !fatal.is_empty(),
            withheld_passes,
            &log_tail(&paths.log),
            now_ms,
        ))
    }

    /// Forget instances `keep` rejects, closing their pipes.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.instances.retain(|instance_id, _| keep(instance_id));
    }

    /// Instances with reader state.
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.instances.len()
    }
}

/// The last few lines of the runtime log, bounded and printable.
#[must_use]
pub fn log_tail(path: &Path) -> Vec<String> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(length) = file.metadata().map(|metadata| metadata.len()) else {
        return Vec::new();
    };
    let start = length.saturating_sub(LOG_TAIL_BYTES);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut bytes = Vec::new();
    if file.take(LOG_TAIL_BYTES).read_to_end(&mut bytes).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines().collect::<Vec<_>>();
    if start > 0 && !lines.is_empty() {
        // The first line was cut by the seek.
        lines.remove(0);
    }
    let lines = lines
        .into_iter()
        .map(|line| {
            line.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .take(LOG_LINE_CHARS)
                .collect::<String>()
        })
        .filter(|line| !line.trim().is_empty())
        .collect::<Vec<_>>();
    lines[lines.len().saturating_sub(LOG_TAIL_LINES)..].to_vec()
}

/// Detection Finding for counters that fired on one instance.
#[must_use]
pub fn finding(
    node_name: &str,
    instance: &InstanceFacts,
    counters: &BTreeMap<&'static str, u64>,
    fatal: bool,
    withheld_passes: u64,
    log_tail: &[String],
    time_ms: i64,
) -> OcsfEvent {
    let context = EventContext {
        sandbox_id: instance.sandbox_id.clone(),
        sandbox_name: instance.sandbox_id.clone(),
        container_image: String::new(),
        container_image_uid: None,
        hostname: node_name.to_string(),
        product_version: env!("CARGO_PKG_VERSION").to_string(),
        proxy_ip: std::net::IpAddr::from([0, 0, 0, 0]),
        proxy_port: 0,
        origin: EventOrigin::Supervisor,
    };
    let (uid_kind, title, severity, confidence) = if fatal {
        (
            "runtime-fault",
            "Sandbox Runtime Fault",
            SeverityId::Critical,
            ConfidenceId::High,
        )
    } else {
        (
            "runtime-errors",
            "Sandbox Runtime Errors",
            SeverityId::High,
            ConfidenceId::Medium,
        )
    };
    let description = WATCHED
        .iter()
        .filter(|counter| counters.contains_key(counter.name))
        .map(|counter| counter.meaning)
        .collect::<Vec<_>>()
        .join("; ");
    let values = counters
        .iter()
        .map(|(name, value)| (*name, value.to_string()))
        .collect::<Vec<_>>();
    let mut evidence = vec![("instance_id", instance.instance_id.as_str())];
    evidence.extend(values.iter().map(|(name, value)| (*name, value.as_str())));
    if let Some(last) = log_tail.last() {
        evidence.push(("runtime_log", last.as_str()));
    }
    let names = counters.keys().copied().collect::<Vec<_>>().join(", ");
    let mut event = DetectionFindingBuilder::new(&context)
        .activity(ActivityId::Open)
        .action(ActionId::Observed)
        .disposition(DispositionId::Detected)
        .severity(severity)
        .is_alert(true)
        .confidence(confidence)
        .finding_info(
            FindingInfo::new(
                &format!("{uid_kind}:{}:{time_ms}", instance.instance_id),
                title,
            )
            .with_desc(&description),
        )
        .evidence_pairs(&evidence)
        .log_source("runtime-metrics")
        .unmapped(
            "runtime_telemetry",
            json!({
                "node_name": node_name,
                "instance_id": instance.instance_id,
                "sandbox_id": instance.sandbox_id,
                "generation": instance.generation,
                "counters": counters,
                "withheld_passes": withheld_passes,
                "log_tail": log_tail,
            }),
        )
        .message(format!(
            "{title} on instance {}: {names}",
            instance.instance_id
        ))
        .build();
    if let OcsfEvent::DetectionFinding(finding) = &mut event {
        let mut device = Device::linux(node_name);
        device.uid = Some(instance.instance_id.clone());
        device.container = Some(Container {
            name: instance.sandbox_id.clone(),
            uid: Some(instance.sandbox_id.clone()),
            image: None,
        });
        finding.base.set_time(time_ms);
        finding.base.set_device(device);
        finding.base.metadata.product = Product {
            name: PRODUCT_NAME.to_string(),
            vendor_name: "OpenShell".to_string(),
            version: Some(context.product_version),
        };
    }
    event
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write as _;

    use super::*;

    const NOW: i64 = 1_765_000_000_000;

    fn instance() -> InstanceFacts {
        InstanceFacts {
            instance_id: "0123456789".into(),
            sandbox_id: "sandbox-1".into(),
            generation: "gen-1".into(),
        }
    }

    /// A metrics pipe plus log in a temporary directory, with a writer end
    /// held open the way Firecracker holds it.
    struct Runtime {
        _dir: tempfile::TempDir,
        paths: RuntimeTelemetry,
        writer: Option<File>,
    }

    impl Runtime {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let paths = RuntimeTelemetry {
                metrics: dir.path().join("metrics.fifo"),
                log: dir.path().join("firecracker.log"),
            };
            nix::unistd::mkfifo(
                &paths.metrics,
                nix::sys::stat::Mode::from_bits_truncate(0o600),
            )
            .unwrap();
            std::fs::write(&paths.log, "").unwrap();
            let writer = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&paths.metrics)
                .unwrap();
            Self {
                _dir: dir,
                paths,
                writer: Some(writer),
            }
        }

        fn write(&mut self, text: &str) {
            self.writer
                .as_mut()
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }

        fn line(&mut self, value: &serde_json::Value) {
            self.write(&format!("{value}\n"));
        }

        fn log(&self, text: &str) {
            std::fs::OpenOptions::new()
                .append(true)
                .open(&self.paths.log)
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        }

        /// The runtime exits: its end of the pipe closes.
        fn exit(&mut self) {
            self.writer = None;
        }
    }

    fn quiet() -> serde_json::Value {
        json!({
            "utc_timestamp_ms": NOW,
            "seccomp": {"num_faults": 0},
            "signals": {"sigsegv": 0, "sigbus": 0, "sigill": 0, "sigpipe": 0},
            "vmm": {"panic_count": 0},
            "vcpu": {"failures": 0, "exit_io_in": 12},
        })
    }

    fn with(path: &str, value: u64) -> serde_json::Value {
        let mut line = quiet();
        let (outer, inner) = path.split_once('.').unwrap();
        line[outer][inner] = json!(value);
        line
    }

    fn json(event: &OcsfEvent) -> serde_json::Value {
        event.to_json().unwrap()
    }

    fn assert_valid(event: &OcsfEvent) {
        let value = json(event);
        if let Err(error) = openshell_ocsf_validate::validate_event(&value) {
            panic!("invalid OCSF event: {error}\n{value:#}");
        }
    }

    #[test]
    fn only_watched_nonzero_counters_count() {
        assert!(nonzero_counters(&quiet()).is_empty());
        let mut line = with("seccomp.num_faults", 1);
        line["signals"]["sigpipe"] = json!(4);
        let fired = nonzero_counters(&line);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].0.name, "seccomp.num_faults");
        assert!(nonzero_counters(&json!({"seccomp": "x"})).is_empty());
    }

    #[test]
    fn quiet_lines_raise_nothing() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        runtime.line(&quiet());
        runtime.line(&quiet());
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
    }

    #[test]
    fn a_seccomp_fault_flushed_at_exit_becomes_one_attributed_finding() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        // The node opens the pipe while the VMM runs.
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        runtime.line(&quiet());
        runtime.log(
            "2026-12-16T00:00:00.000000000 [0123456789:fc_vcpu 0:ERROR] Shutting down VM after intercepting a bad syscall (41).\n",
        );
        runtime.line(&with("seccomp.num_faults", 1));
        runtime.exit();
        let event = reader
            .poll("node-a", &instance(), &runtime.paths, NOW + 1)
            .expect("finding");
        assert_valid(&event);
        let value = json(&event);
        assert_eq!(value["class_uid"], 2004);
        assert_eq!(value["severity_id"], 5);
        assert_eq!(value["time"], NOW + 1);
        assert_eq!(value["device"]["uid"], "0123456789");
        assert_eq!(value["device"]["hostname"], "node-a");
        assert_eq!(value["device"]["container"]["name"], "sandbox-1");
        assert_eq!(value["finding_info"]["title"], "Sandbox Runtime Fault");
        assert_eq!(
            value["unmapped"]["runtime_telemetry"]["counters"]["seccomp.num_faults"],
            1
        );
        let tail = value["unmapped"]["runtime_telemetry"]["log_tail"]
            .as_array()
            .unwrap();
        assert!(tail[0].as_str().unwrap().contains("bad syscall (41)"));
        assert_eq!(value["metadata"]["product"]["name"], PRODUCT_NAME);
        // A store metric stays set on any later line; it is reported once.
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW + 2)
                .is_none()
        );
    }

    #[test]
    fn fatal_counters_are_reported_once_per_instance() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        runtime.line(&with("vmm.panic_count", 1));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_some()
        );
        runtime.line(&with("vmm.panic_count", 1));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        // A different fatal counter is still news.
        runtime.line(&with("signals.sigsegv", 1));
        let event = reader
            .poll("node-a", &instance(), &runtime.paths, NOW)
            .unwrap();
        let counters = &json(&event)["unmapped"]["runtime_telemetry"]["counters"];
        assert_eq!(counters, &json!({"signals.sigsegv": 1}));
    }

    #[test]
    fn repeatable_errors_are_rate_limited_and_withheld_counts_carried() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        runtime.line(&with("vcpu.failures", 2));
        let first = reader
            .poll("node-a", &instance(), &runtime.paths, NOW)
            .unwrap();
        assert_valid(&first);
        assert_eq!(json(&first)["severity_id"], 4);
        assert_eq!(
            json(&first)["finding_info"]["title"],
            "Sandbox Runtime Errors"
        );
        for minute in 1..=3 {
            runtime.line(&with("vcpu.failures", 5));
            assert!(
                reader
                    .poll("node-a", &instance(), &runtime.paths, NOW + minute * 60_000)
                    .is_none()
            );
        }
        runtime.line(&with("vcpu.failures", 1));
        let later = reader
            .poll(
                "node-a",
                &instance(),
                &runtime.paths,
                NOW + REPEAT_COOLDOWN_MS,
            )
            .unwrap();
        let telemetry = &json(&later)["unmapped"]["runtime_telemetry"];
        assert_eq!(telemetry["counters"]["vcpu.failures"], 16);
        assert_eq!(telemetry["withheld_passes"], 3);
    }

    #[test]
    fn a_fatal_counter_is_not_held_back_by_the_repeat_cooldown() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        runtime.line(&with("vcpu.failures", 1));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_some()
        );
        let mut line = with("vcpu.failures", 3);
        line["seccomp"]["num_faults"] = json!(1);
        runtime.line(&line);
        let event = reader
            .poll("node-a", &instance(), &runtime.paths, NOW + 1)
            .unwrap();
        let telemetry = &json(&event)["unmapped"]["runtime_telemetry"];
        assert_eq!(json(&event)["severity_id"], 5);
        assert_eq!(
            telemetry["counters"],
            json!({"seccomp.num_faults": 1, "vcpu.failures": 3})
        );
    }

    #[test]
    fn partial_garbage_and_oversized_lines_are_skipped() {
        let mut runtime = Runtime::new();
        let mut reader = RuntimeTelemetryReader::default();
        // Half a line: nothing until the rest arrives.
        let line = with("signals.sigbus", 1).to_string();
        let (head, rest) = line.split_at(10);
        runtime.write(head);
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        runtime.write("not json\n");
        // The half line and the garbage form one unparseable line.
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        runtime.write(&format!("{rest}\n"));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        // An oversized line is dropped whole, even its tail.
        let filler = "x".repeat(40 * 1024);
        for _ in 0..7 {
            runtime.write(&filler);
            assert!(
                reader
                    .poll("node-a", &instance(), &runtime.paths, NOW)
                    .is_none()
            );
        }
        runtime.write(&format!("{line}\n"));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_none()
        );
        // The next whole line is read normally.
        runtime.line(&with("signals.sigbus", 1));
        assert!(
            reader
                .poll("node-a", &instance(), &runtime.paths, NOW)
                .is_some()
        );
    }

    #[test]
    fn a_missing_pipe_is_retried_and_forgotten_instances_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let paths = RuntimeTelemetry {
            metrics: dir.path().join("metrics.fifo"),
            log: dir.path().join("firecracker.log"),
        };
        let mut reader = RuntimeTelemetryReader::default();
        assert!(reader.poll("node-a", &instance(), &paths, NOW).is_none());
        assert_eq!(reader.tracked(), 1);
        reader.retain(|_| false);
        assert_eq!(reader.tracked(), 0);
    }

    #[test]
    fn the_log_tail_is_bounded_and_printable() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("firecracker.log");
        assert!(log_tail(&log).is_empty());
        let mut text = String::new();
        for index in 0..400 {
            writeln!(text, "line {index}").unwrap();
        }
        text.push_str(&"y".repeat(2000));
        text.push_str("\x1b[31m\n");
        std::fs::write(&log, text).unwrap();
        let tail = log_tail(&log);
        assert_eq!(tail.len(), LOG_TAIL_LINES);
        assert_eq!(tail[0], "line 396");
        let last = tail.last().unwrap();
        assert_eq!(last.chars().count(), LOG_LINE_CHARS);
        assert!(!last.chars().any(char::is_control));
    }
}
