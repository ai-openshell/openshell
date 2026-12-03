// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Symbolic analysis of Cedar sandbox policies.
//!
//! [`Analyzer`] answers questions about policy sets for every request the
//! sandbox schema admits, not for sample requests: it compiles the policies
//! into SMT with Cedar's symbolic compiler and asks cvc5. An answer is either
//! proved or comes with a concrete counterexample request.
//!
//! The solver runs as a separate process for each check. Checks are bounded:
//! a fixed number run at once, a check waits a bounded time for its turn, and
//! a check that runs past its time limit is killed. Policy enforcement never
//! depends on analysis; callers decide what an unavailable answer means.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use cedar_policy::{PolicySet, Schema};
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet};
use openshell_policy_cedar_schema::SANDBOX_SCHEMA_SRC;
use tokio::process::Command;
use tokio::sync::Semaphore;

/// Limits and location of the solver.
#[derive(Debug, Clone)]
pub struct AnalyzerConfig {
    /// Absolute path of the cvc5 executable.
    pub solver_path: PathBuf,
    /// Longest one check may run, from its start to its answer.
    pub check_timeout: Duration,
    /// Most checks that run at once.
    pub max_concurrent_checks: usize,
    /// Longest a check waits for its turn before it is refused.
    pub queue_timeout: Duration,
}

impl AnalyzerConfig {
    /// Default limits for the solver at `solver_path`.
    #[must_use]
    pub fn new(solver_path: impl Into<PathBuf>) -> Self {
        Self {
            solver_path: solver_path.into(),
            check_timeout: Duration::from_secs(10),
            max_concurrent_checks: 2,
            queue_timeout: Duration::from_secs(5),
        }
    }
}

/// Why a check produced no answer.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum AnalysisError {
    /// A policy set does not parse or does not type-check against the schema.
    #[error("policy cannot be analyzed: {0}")]
    #[diagnostic(code(openshell::policy_cedar_analysis::invalid_policy))]
    InvalidPolicy(String),
    /// Every check slot stayed busy for the whole queue timeout.
    #[error("policy analysis is busy; try again")]
    #[diagnostic(code(openshell::policy_cedar_analysis::busy))]
    Busy,
    /// The check ran past its time limit and was stopped.
    #[error("policy analysis timed out")]
    #[diagnostic(code(openshell::policy_cedar_analysis::timed_out))]
    TimedOut,
    /// The solver could not be started or failed, or gave no definite answer.
    #[error("policy analysis is unavailable: {0}")]
    #[diagnostic(code(openshell::policy_cedar_analysis::unavailable))]
    Unavailable(String),
}

/// A request one policy set allows and another denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counterexample {
    /// The request's action id, such as `NetworkConnect`.
    pub action: String,
    /// The request and the entities it was evaluated with, as Cedar prints
    /// them.
    pub request: String,
}

/// The answer to [`Analyzer::implies`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Implication {
    /// Every request the first set allows, the second allows too.
    Holds,
    /// A request the first set allows and the second denies.
    Violated(Counterexample),
}

/// Runs symbolic checks of policy sets against the sandbox schema.
#[derive(Debug, Clone)]
pub struct Analyzer {
    config: Arc<AnalyzerConfig>,
    schema: Arc<Schema>,
    slots: Arc<Semaphore>,
}

impl Analyzer {
    /// Creates an analyzer with `config`. The solver is started per check, so
    /// a missing executable surfaces as [`AnalysisError::Unavailable`] then.
    ///
    /// # Errors
    ///
    /// Returns an error if the sandbox schema does not parse or a limit is
    /// zero.
    pub fn new(config: AnalyzerConfig) -> Result<Self, AnalysisError> {
        if config.max_concurrent_checks == 0
            || config.check_timeout.is_zero()
            || config.queue_timeout.is_zero()
        {
            return Err(AnalysisError::Unavailable(
                "analysis limits must be greater than zero".to_string(),
            ));
        }
        let (schema, _) = Schema::from_cedarschema_str(SANDBOX_SCHEMA_SRC)
            .map_err(|e| AnalysisError::Unavailable(format!("sandbox schema: {e}")))?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(config.max_concurrent_checks)),
            config: Arc::new(config),
            schema: Arc::new(schema),
        })
    }

    /// Checks that every request `narrower` allows, `wider` allows too.
    ///
    /// # Errors
    ///
    /// Returns an error if a policy set cannot be analyzed, or the check gets
    /// no answer within its limits.
    pub async fn implies(&self, narrower: &str, wider: &str) -> Result<Implication, AnalysisError> {
        let narrower = parse(narrower)?;
        let wider = parse(wider)?;
        let _slot = tokio::time::timeout(self.config.queue_timeout, self.slots.acquire())
            .await
            .map_err(|_| AnalysisError::Busy)?
            .map_err(|_| AnalysisError::Unavailable("analysis is shutting down".to_string()))?;
        tokio::time::timeout(
            self.config.check_timeout,
            self.run_implies(&narrower, &wider),
        )
        .await
        .map_err(|_| AnalysisError::TimedOut)?
    }

    async fn run_implies(
        &self,
        narrower: &PolicySet,
        wider: &PolicySet,
    ) -> Result<Implication, AnalysisError> {
        // One solver serves every request environment of this check. It is
        // killed when the check ends or is cancelled.
        let mut compiler = CedarSymCompiler::new(self.solver()?).map_err(unavailable)?;
        for env in self.schema.request_envs() {
            let compile = |set: &PolicySet| {
                CompiledPolicySet::compile(set, &env, &self.schema)
                    .map_err(|e| AnalysisError::InvalidPolicy(e.to_string()))
            };
            let (narrower, wider) = (compile(narrower)?, compile(wider)?);
            if let Some(found) = compiler
                .check_implies_with_counterexample_opt(&narrower, &wider)
                .await
                .map_err(unavailable)?
            {
                return Ok(Implication::Violated(Counterexample {
                    action: env.action().id().unescaped().to_string(),
                    request: format!("{}\n{}", found.request, found.entities.as_ref()),
                }));
            }
        }
        Ok(Implication::Holds)
    }

    /// Starts the solver once and returns the version line it reports, such
    /// as `This is cvc5 version 1.3.1 [...]`.
    ///
    /// # Errors
    ///
    /// Returns [`AnalysisError::Unavailable`] if the solver does not start or
    /// report a version, and [`AnalysisError::TimedOut`] if it takes longer
    /// than the check timeout.
    pub async fn solver_version(&self) -> Result<String, AnalysisError> {
        let output = tokio::time::timeout(
            self.config.check_timeout,
            Command::new(&self.config.solver_path)
                .arg("--version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| AnalysisError::TimedOut)?
        .map_err(|e| AnalysisError::Unavailable(format!("cannot start the solver: {e}")))?;
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .filter(|line| output.status.success() && !line.is_empty())
            .map(str::to_string)
            .ok_or_else(|| AnalysisError::Unavailable("the solver reported no version".to_string()))
    }

    fn solver(&self) -> Result<LocalSolver, AnalysisError> {
        let limit_ms = self.config.check_timeout.as_millis();
        LocalSolver::from_command(
            Command::new(&self.config.solver_path)
                .args(["--lang", "smt"])
                // The solver stops itself too, in case it outlives the check.
                .arg(format!("--tlimit={limit_ms}"))
                .kill_on_drop(true),
        )
        .map_err(|e| AnalysisError::Unavailable(format!("cannot start the solver: {e}")))
    }
}

fn parse(src: &str) -> Result<PolicySet, AnalysisError> {
    PolicySet::from_str(src).map_err(|e| AnalysisError::InvalidPolicy(e.to_string()))
}

fn unavailable(error: impl std::fmt::Display) -> AnalysisError {
    AnalysisError::Unavailable(error.to_string())
}
