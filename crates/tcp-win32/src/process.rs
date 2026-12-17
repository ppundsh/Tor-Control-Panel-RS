use std::io::{BufRead, BufReader};
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use tcp_core::sanitize::validate_safe_local_path;
use thiserror::Error;
use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::Threading::{OpenThread, ResumeThread, THREAD_SUSPEND_RESUME};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
    JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const CREATE_SUSPENDED: u32 = 0x00000004;
const MAX_LOG_LINE_LEN: usize = 4096;

#[derive(Debug, Error)]
pub enum ProcessError {
    #[error("Unsafe path rejected: {0}")]
    UnsafePath(#[from] tcp_core::sanitize::SanitizeError),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Win32 Job Object error: {0}")]
    Win32(#[from] windows::core::Error),
    #[error("Failed to resume suspended tor.exe main thread")]
    ResumeFailed,
}

/// Owns a Win32 handle (job, snapshot, thread) and closes it on drop (also on early-error paths).
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn create_configured_job() -> Result<HandleGuard, ProcessError> {
    let job = HandleGuard(unsafe { CreateJobObjectW(None, None)? });
    unsafe {
        let mut ext_limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        ext_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &ext_limits as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )?;

        let ui_limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS,
        };
        // Best effort: UI restrictions are defence-in-depth, not required for lifetime control.
        let _ = SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            &ui_limits as *const _ as *const _,
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        );
    }
    Ok(job)
}

/// Resumes every thread of a process created with `CREATE_SUSPENDED`
/// (`std::process::Child` does not expose the primary thread handle).
fn resume_process_threads(pid: u32) -> Result<(), ProcessError> {
    unsafe {
        let snap = HandleGuard(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)?);
        let mut entry = THREADENTRY32 {
            dwSize: std::mem::size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };
        let mut resumed = 0usize;
        let mut ok = Thread32First(snap.0, &mut entry).is_ok();
        while ok {
            if entry.th32OwnerProcessID == pid {
                if let Ok(th) = OpenThread(THREAD_SUSPEND_RESUME, BOOL::from(false), entry.th32ThreadID) {
                    let th = HandleGuard(th);
                    if ResumeThread(th.0) != u32::MAX {
                        resumed += 1;
                    }
                }
            }
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            ok = Thread32Next(snap.0, &mut entry).is_ok();
        }
        if resumed == 0 {
            return Err(ProcessError::ResumeFailed);
        }
    }
    Ok(())
}

pub struct TorProcessHandle {
    child: Child,
    job: HANDLE,
}

unsafe impl Send for TorProcessHandle {}

impl TorProcessHandle {
    /// Spawns `tor.exe -f <torrc>` inside a Win32 Job Object (kill-on-close lifetime
    /// control + UI restrictions) with a cleared environment and a fixed working
    /// directory to reduce DLL planting. This is *not* a privilege sandbox: tor.exe runs
    /// with the same token and integrity level as the panel.
    pub fn spawn(
        tor_exe: &Path,
        torrc_path: &Path,
        log_tx: Sender<String>,
    ) -> Result<Self, ProcessError> {
        let safe_exe = validate_safe_local_path(tor_exe, true)?;
        let safe_torrc = validate_safe_local_path(torrc_path, false)?;
        let work_dir = safe_exe.parent().unwrap_or_else(|| Path::new("."));
        // tor also reads a defaults file (`%APPDATA%\tor\torrc-defaults`) left by other
        // tor installations; point it at an empty file owned by this profile instead.
        let defaults = safe_torrc.with_file_name("torrc-defaults");
        std::fs::write(&defaults, b"# Intentionally empty: tor must not read another defaults file.\n")?;

        let mut cmd = Command::new(&safe_exe);
        cmd.arg("--defaults-torrc")
            .arg(&defaults)
            .arg("-f")
            .arg(&safe_torrc)
            .current_dir(work_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // Minimal required Windows environment variables
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            cmd.env("SystemRoot", &sys_root);
            cmd.env("WINDIR", &sys_root);
            cmd.env(
                "PATH",
                format!("{};{}\\System32", work_dir.display(), sys_root),
            );
        }

        // Lifetime control ordering (no window where tor.exe or a pluggable transport
        // it launches can run outside the job):
        //   1. create + configure the job first,
        //   2. spawn tor.exe suspended,
        //   3. assign it to the job, 4. resume.
        // Any failure after spawning kills the suspended child, so no orphan tor.exe
        // is ever left running, and the job handle is closed by `HandleGuard`.
        let job = create_configured_job()?;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
        let mut child = cmd.spawn()?;

        let attach = (|| -> Result<(), ProcessError> {
            let child_handle = HANDLE(child.as_raw_handle());
            unsafe { AssignProcessToJobObject(job.0, child_handle)? };
            resume_process_threads(child.id())
        })();
        if let Err(e) = attach {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        let job = {
            let h = job.0;
            std::mem::forget(job);
            h
        };

        if let Some(stdout) = child.stdout.take() {
            let tx = log_tx.clone();
            thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let bounded: String = line.chars().take(MAX_LOG_LINE_LEN).collect();
                    if tx.send(bounded).is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let tx = log_tx;
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let bounded: String = line.chars().take(MAX_LOG_LINE_LEN).collect();
                    if tx.send(format!("[stderr] {bounded}")).is_err() {
                        break;
                    }
                }
            });
        }

        Ok(Self { child, job })
    }

    /// Process ID of the spawned tor.exe (used to verify ControlPort ownership).
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    /// Waits up to `limit` for tor to exit by itself; `false` when it is still running.
    pub fn wait_exit(&mut self, limit: std::time::Duration) -> bool {
        let end = std::time::Instant::now() + limit;
        loop {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for TorProcessHandle {
    fn drop(&mut self) {
        self.kill();
        unsafe {
            let _ = CloseHandle(self.job);
        }
    }
}
