//! Process execution behind a trait, so the driver can be tested without spawning anything.

use std::time::Duration;

use async_trait::async_trait;
use tokio::{process::Command, time};

use super::{command::CommandSpec, process_tree::ProcessTree};

/// Internal errors from script invocation, translated by `classify_outcome`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InvokeError {
    /// The stdin payload could not be serialized.
    #[error("payload serialization failed")]
    Serialize(#[source] serde_json::Error),
    /// The process could not be started.
    #[error("script spawn failed")]
    Spawn(#[source] std::io::Error),
    /// Writing the payload to the process's stdin failed.
    #[error("script stdin write failed")]
    StdinWrite(#[source] std::io::Error),
    /// Waiting for the process to exit failed.
    #[error("script wait failed")]
    Wait(#[source] std::io::Error),
    /// The process outlived its timeout and it, with everything it started, was killed.
    #[error("script timed out")]
    Timeout,
}

/// How a script process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptExit {
    /// The process exited with this code.
    Code(i32),
    /// A signal ended the process, with its number when the platform reports one.
    Signal(Option<i32>),
}

impl From<std::process::ExitStatus> for ScriptExit {
    fn from(status: std::process::ExitStatus) -> Self {
        if let Some(code) = status.code() {
            return Self::Code(code);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            Self::Signal(status.signal())
        }
        #[cfg(not(unix))]
        Self::Signal(None)
    }
}

/// Runs a [`CommandSpec`] and reports how it exited.
#[async_trait]
pub(crate) trait ScriptRunner: Send + Sync {
    /// Runs `spec` with `payload` on stdin and returns how it exited.
    async fn run(
        &self,
        spec: CommandSpec,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<ScriptExit, InvokeError>;
}

/// Runs scripts as real child processes.
pub(crate) struct ProcessScriptRunner;

#[async_trait]
impl ScriptRunner for ProcessScriptRunner {
    async fn run(
        &self,
        spec: CommandSpec,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<ScriptExit, InvokeError> {
        use tokio::io::AsyncWriteExt as _;

        let mut command = Command::new(&spec.program);
        command
            .args(&spec.args)
            .env_clear()
            .envs(spec.env.iter().map(|(k, v)| (k, v)));
        ProcessTree::prepare(&mut command);

        let mut child = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(InvokeError::Spawn)?;
        // Declared after `child`, so a dropped invocation kills the tree before the script itself.
        let mut tree = ProcessTree::adopt(&child).map_err(InvokeError::Spawn)?;

        let run = async {
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(payload)
                    .await
                    .map_err(InvokeError::StdinWrite)?;
            }
            child.wait().await.map_err(InvokeError::Wait)
        };

        match time::timeout(timeout, run).await {
            Ok(Ok(status)) => {
                tree.disarm();
                Ok(status.into())
            }
            Ok(Err(e)) => Err(e),
            Err(_timeout) => {
                // Kill the tree before reaping the script, so its process group id can't be reused.
                tree.kill();
                let _ = child.kill().await;
                Err(InvokeError::Timeout)
            }
        }
    }
}

/// A [`ScriptRunner`] that records what it was asked to run and returns a canned outcome.
#[cfg(test)]
pub(crate) struct RecordingRunner {
    reply: Result<ScriptExit, fn() -> InvokeError>,
    calls: std::sync::Mutex<Vec<(CommandSpec, Vec<u8>)>>,
}

#[cfg(test)]
impl RecordingRunner {
    /// A runner whose every invocation exits with `code`.
    pub(crate) fn exiting(code: i32) -> Self {
        Self {
            reply: Ok(ScriptExit::Code(code)),
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// A runner whose every invocation fails with a fresh error from `make`.
    pub(crate) fn failing(make: fn() -> InvokeError) -> Self {
        Self {
            reply: Err(make),
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The single recorded invocation; panics unless there was exactly one.
    pub(crate) fn only_call(&self) -> (CommandSpec, Vec<u8>) {
        let calls = self.calls.lock().expect("recorder lock");
        assert_eq!(calls.len(), 1, "expected exactly one invocation");
        calls[0].clone()
    }

    /// The stdin payload of the single recorded invocation, parsed as JSON.
    pub(crate) fn only_payload(&self) -> serde_json::Value {
        let (_, payload) = self.only_call();
        serde_json::from_slice(&payload).expect("payload must be JSON")
    }
}

#[cfg(test)]
#[async_trait]
impl ScriptRunner for RecordingRunner {
    async fn run(
        &self,
        spec: CommandSpec,
        payload: &[u8],
        _timeout: Duration,
    ) -> Result<ScriptExit, InvokeError> {
        self.calls
            .lock()
            .expect("recorder lock")
            .push((spec, payload.to_vec()));
        match self.reply {
            Ok(exit) => Ok(exit),
            Err(make) => Err(make()),
        }
    }
}

/// These run real shell scripts, so they only cover Unix.
#[cfg(all(test, unix))]
mod process_tree_tests {
    use std::path::Path;

    use super::*;

    /// A script that starts a long-running child, records its pid, then runs `then`.
    fn script_with_child(pid_file: &Path, then: &str) -> CommandSpec {
        CommandSpec {
            program: "/bin/sh".into(),
            args: vec![
                "-c".into(),
                format!("sleep 60 & echo $! > '{}'; {then}", pid_file.display()).into(),
            ],
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        }
    }

    async fn recorded_pid(pid_file: &Path) -> libc::pid_t {
        for _ in 0..200 {
            if let Some(pid) = std::fs::read_to_string(pid_file)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                return pid;
            }
            time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the script never recorded its child's pid");
    }

    fn is_running(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Waits for `pid` to go away, since a killed orphan is reaped asynchronously.
    async fn is_gone(pid: libc::pid_t) -> bool {
        for _ in 0..200 {
            if !is_running(pid) {
                return true;
            }
            time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_timeout_kills_the_children_the_script_started() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pid_file = dir.path().join("child.pid");
        let spec = script_with_child(&pid_file, "wait");

        let result = ProcessScriptRunner
            .run(spec, b"", Duration::from_secs(1))
            .await;

        assert!(matches!(result, Err(InvokeError::Timeout)));
        assert!(is_gone(recorded_pid(&pid_file).await).await);
    }

    #[tokio::test]
    async fn a_dropped_invocation_kills_the_children_the_script_started() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pid_file = dir.path().join("child.pid");
        let spec = script_with_child(&pid_file, "wait");

        // The outer timeout drops the invocation long before its own one fires.
        let outcome = time::timeout(
            Duration::from_secs(1),
            ProcessScriptRunner.run(spec, b"", Duration::from_secs(60)),
        )
        .await;

        assert!(outcome.is_err(), "the invocation should still be running");
        assert!(is_gone(recorded_pid(&pid_file).await).await);
    }

    #[tokio::test]
    async fn a_script_that_exits_on_its_own_is_not_killed_afterwards() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pid_file = dir.path().join("child.pid");
        let spec = script_with_child(&pid_file, "exit 0");

        let result = ProcessScriptRunner
            .run(spec, b"", Duration::from_secs(10))
            .await;

        assert_eq!(result.expect("the script exits"), ScriptExit::Code(0));
        let pid = recorded_pid(&pid_file).await;
        assert!(is_running(pid), "disarming must leave the group alone");
        // SAFETY: cleans up the child this test deliberately left running.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}
