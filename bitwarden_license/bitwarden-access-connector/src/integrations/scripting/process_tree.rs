//! Kills a script's whole process tree, not just the script.
//!
//! Killing only the script leaves anything it started, such as a `curl` or `ssh` it was waiting
//! on, running on as an orphan. That orphan can finish later and apply a timed-out attempt's
//! password to the target after a newer attempt has already succeeded. A [`ProcessTree`] puts the
//! script in its own process group (Unix) or Job Object (Windows) so the tree dies together.
//!
//! Scripts that deliberately detach, with `setsid`, a double fork or `nohup`, leave the group and
//! are outside the script contract.

use std::io;

use tokio::process::{Child, Command};

/// The tree of processes started by one script. Dropping it kills the tree, unless
/// [`disarm`](Self::disarm) was called.
pub(crate) struct ProcessTree(platform::Tree);

impl ProcessTree {
    /// Readies `command` to start in its own tree. Call before spawning.
    pub(crate) fn prepare(command: &mut Command) {
        platform::prepare(command);
    }

    /// Takes charge of the tree rooted at a freshly spawned `child`.
    pub(crate) fn adopt(child: &Child) -> io::Result<Self> {
        platform::Tree::adopt(child).map(Self)
    }

    /// Kills every process in the tree. Safe to call again.
    pub(crate) fn kill(&mut self) {
        self.0.kill();
    }

    /// Leaves the tree alone when dropped, for a script that has exited and been reaped. On Unix
    /// its process group id may be reused by then, so killing it could hit an unrelated process.
    pub(crate) fn disarm(&mut self) {
        self.0.disarm();
    }
}

impl Drop for ProcessTree {
    fn drop(&mut self) {
        self.kill();
    }
}

#[cfg(unix)]
mod platform {
    use std::io;

    use tokio::process::{Child, Command};

    pub(super) fn prepare(command: &mut Command) {
        // A new group whose id is the script's pid.
        command.process_group(0);
    }

    pub(super) struct Tree {
        group: Option<libc::pid_t>,
    }

    impl Tree {
        pub(super) fn adopt(child: &Child) -> io::Result<Self> {
            let group = child
                .id()
                .and_then(|pid| libc::pid_t::try_from(pid).ok())
                .ok_or_else(|| io::Error::other("script exited before its tree was tracked"))?;
            Ok(Self { group: Some(group) })
        }

        pub(super) fn kill(&mut self) {
            if let Some(group) = self.group {
                // SAFETY: `killpg` only sends a signal. The group id stays ours until the script
                // is reaped, since a zombie leader still holds its pid.
                unsafe { libc::killpg(group, libc::SIGKILL) };
            }
        }

        pub(super) fn disarm(&mut self) {
            self.group = None;
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::{io, mem, os::windows::io::AsRawHandle as _, ptr};

    use tokio::process::{Child, Command};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject,
        },
    };

    pub(super) fn prepare(_command: &mut Command) {}

    /// A Job Object holding the script. `KILL_ON_JOB_CLOSE` also ends the tree if the connector
    /// itself dies.
    pub(super) struct Tree {
        job: Option<HANDLE>,
    }

    // SAFETY: a Job Object handle can be used from any thread.
    unsafe impl Send for Tree {}

    impl Tree {
        pub(super) fn adopt(child: &Child) -> io::Result<Self> {
            let process = child
                .raw_handle()
                .ok_or_else(|| io::Error::other("script exited before its tree was tracked"))?;

            // SAFETY: each call is checked, and the handle is closed by `Drop` on every path.
            unsafe {
                let job = CreateJobObjectW(ptr::null(), ptr::null());
                if job.is_null() {
                    return Err(io::Error::last_os_error());
                }
                let tree = Self { job: Some(job) };

                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    ptr::from_ref(&limits).cast(),
                    mem::size_of_val(&limits) as u32,
                ) == 0
                    || AssignProcessToJobObject(job, process as HANDLE) == 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(tree)
            }
        }

        pub(super) fn kill(&mut self) {
            if let Some(job) = self.job {
                // SAFETY: `job` is a live handle owned by this value.
                unsafe { TerminateJobObject(job, 1) };
            }
        }

        // Closing the job also ends anything the script left behind.
        pub(super) fn disarm(&mut self) {}
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            if let Some(job) = self.job.take() {
                // SAFETY: `job` is a live handle, closed exactly once.
                unsafe { CloseHandle(job) };
            }
        }
    }
}
