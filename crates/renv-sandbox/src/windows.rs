//! Hardened Windows sandbox & OS-identity adapter (R2.1):
//! - Real Win32 Job Objects (zero-race CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread;
//!   detach preserves memory/process/CPU limits while clearing ONLY KILL_ON_JOB_CLOSE — R2.1-03).
//! - Real Win32 Restricted Tokens (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`) with strict fail-closed
//!   refusal before spawning any unrestricted fallback (R2.1-07).
//! - Real per-execution Windows AppContainer profiles (`Renv.Sandbox.<pid>.<seq>`) cleaned up via
//!   `DeleteAppContainerProfile` (R2.1-07).
//! - Real NTFS read-only TOCTOU executable lock (`CreateFileW(GENERIC_READ, FILE_SHARE_READ)` —
//!   no `FILE_SHARE_WRITE`, no `FILE_SHARE_DELETE`) hashed directly on the locked handle and held
//!   open across `CreateProcessW`/`CreateProcessAsUserW` (R2.1-01).
//! - Strong Win32 process identity (`GetProcessTimes` 100ns creation FILETIME +
//!   `QueryFullProcessImageNameW` + `K32GetProcessMemoryInfo` RSS) and spoof-proof
//!   `GetSystemDirectoryW` (R2.1-02, R2.1-05).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};

use renv_common::sha256::Sha256;
use renv_common::{RenvError, Result, SandboxMode, SandboxStatusReport};

use crate::policy::{FilesystemPolicy, HostSandboxCapabilities, NetworkPolicy, SandboxedSpawnSpec};
use crate::{SandboxedChild, SandboxedChildInner, build_sanitized_env, compute_enforcement_level};

type Handle = *mut core::ffi::c_void;
type Bool = i32;
type Dword = u32;
type Hresult = i32;

const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
const INFINITE: Dword = 0xFFFF_FFFF;
const WAIT_OBJECT_0: Dword = 0x0000_0000;
const WAIT_TIMEOUT: Dword = 0x0000_0102;
const STILL_ACTIVE: Dword = 259;

const GENERIC_READ: Dword = 0x8000_0000;
const FILE_SHARE_READ: Dword = 0x0000_0001;
const OPEN_EXISTING: Dword = 3;
const FILE_ATTRIBUTE_NORMAL: Dword = 0x0000_0080;

const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;

const CREATE_SUSPENDED: Dword = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: Dword = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: Dword = 0x0008_0000;
const STARTF_USESTDHANDLES: Dword = 0x0000_0100;
const HANDLE_FLAG_INHERIT: Dword = 0x0000_0001;

const JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS: Dword = 9;
const JOB_OBJECT_LIMIT_PROCESS_TIME: Dword = 0x0000_0002;
const JOB_OBJECT_LIMIT_JOB_TIME: Dword = 0x0000_0004;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: Dword = 0x0000_0008;
const JOB_OBJECT_LIMIT_PROCESS_MEMORY: Dword = 0x0000_0100;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;

const TOKEN_ASSIGN_PRIMARY: Dword = 0x0001;
const TOKEN_DUPLICATE: Dword = 0x0002;
const TOKEN_QUERY: Dword = 0x0008;
const TOKEN_ADJUST_DEFAULT: Dword = 0x0080;
const TOKEN_ADJUST_SESSIONID: Dword = 0x0100;
const DISABLE_MAX_PRIVILEGE: Dword = 0x0001;
const LUA_TOKEN: Dword = 0x0004;

const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
const HRESULT_ERROR_ALREADY_EXISTS: Hresult = 0x8007_00B7u32 as Hresult;

static APPCONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

#[repr(C)]
struct FileTime {
    dw_low_date_time: Dword,
    dw_high_date_time: Dword,
}

impl FileTime {
    fn to_u64(&self) -> u64 {
        ((self.dw_high_date_time as u64) << 32) | (self.dw_low_date_time as u64)
    }
}

#[repr(C)]
struct ProcessMemoryCounters {
    cb: Dword,
    page_fault_count: Dword,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[repr(C)]
struct SecurityAttributes {
    n_length: Dword,
    lp_security_descriptor: *mut core::ffi::c_void,
    b_inherit_handle: Bool,
}

#[repr(C)]
struct StartupInfoW {
    cb: Dword,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: Dword,
    dw_y: Dword,
    dw_x_size: Dword,
    dw_y_size: Dword,
    dw_x_count_chars: Dword,
    dw_y_count_chars: Dword,
    dw_fill_attribute: Dword,
    dw_flags: Dword,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut core::ffi::c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: Dword,
    dw_thread_id: Dword,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: Dword,
    affinity: usize,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
struct SecurityCapabilities {
    app_container_sid: *mut core::ffi::c_void,
    capabilities: *mut core::ffi::c_void,
    capability_count: Dword,
    reserved: Dword,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn ReadFile(
        h_file: Handle,
        lp_buffer: *mut core::ffi::c_void,
        n_number_of_bytes_to_read: Dword,
        lp_number_of_bytes_read: *mut Dword,
        lp_overlapped: *mut core::ffi::c_void,
    ) -> Bool;
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: Dword) -> Dword;
    fn OpenProcess(
        dw_desired_access: Dword,
        b_inherit_handle: Bool,
        dw_process_id: Dword,
    ) -> Handle;
    fn GetProcessTimes(
        h_process: Handle,
        lp_creation_time: *mut FileTime,
        lp_exit_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> Bool;
    fn QueryFullProcessImageNameW(
        h_process: Handle,
        dw_flags: Dword,
        lp_exe_name: *mut u16,
        lpdw_size: *mut Dword,
    ) -> Bool;
    fn K32GetProcessMemoryInfo(
        h_process: Handle,
        ppsmem_counters: *mut ProcessMemoryCounters,
        cb: Dword,
    ) -> Bool;
    fn CreatePipe(
        h_read_pipe: *mut Handle,
        h_write_pipe: *mut Handle,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: Dword,
    ) -> Bool;
    fn SetHandleInformation(h_object: Handle, dw_mask: Dword, dw_flags: Dword) -> Bool;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: Dword,
        dw_share_mode: Dword,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: Dword,
        dw_flags_and_attributes: Dword,
        h_template_file: Handle,
    ) -> Handle;
    fn CreateJobObjectW(
        lp_job_attributes: *const SecurityAttributes,
        lp_name: *const u16,
    ) -> Handle;
    fn SetInformationJobObject(
        h_job: Handle,
        job_object_information_class: Dword,
        lp_job_object_information: *const core::ffi::c_void,
        cb_job_object_information_length: Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
    fn TerminateJobObject(h_job: Handle, u_exit_code: u32) -> Bool;
    fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> Bool;
    fn ResumeThread(h_thread: Handle) -> Dword;
    fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: Dword) -> Dword;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut Dword) -> Bool;
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *const core::ffi::c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut core::ffi::c_void,
        dw_attribute_count: Dword,
        dw_flags: Dword,
        lp_size: *mut usize,
    ) -> Bool;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut core::ffi::c_void,
        dw_flags: Dword,
        attribute: usize,
        lp_value: *mut core::ffi::c_void,
        cb_size: usize,
        lp_previous_value: *mut core::ffi::c_void,
        lp_return_size: *mut usize,
    ) -> Bool;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut core::ffi::c_void);
    fn GetStdHandle(n_std_handle: Dword) -> Handle;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process_handle: Handle,
        desired_access: Dword,
        token_handle: *mut Handle,
    ) -> Bool;
    fn CreateRestrictedToken(
        existing_token_handle: Handle,
        flags: Dword,
        disable_sid_count: Dword,
        sids_to_disable: *const core::ffi::c_void,
        delete_privilege_count: Dword,
        privileges_to_delete: *const core::ffi::c_void,
        restricted_sid_count: Dword,
        sids_to_restrict: *const core::ffi::c_void,
        new_token_handle: *mut Handle,
    ) -> Bool;
    fn CreateProcessAsUserW(
        h_token: Handle,
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const SecurityAttributes,
        lp_thread_attributes: *const SecurityAttributes,
        b_inherit_handles: Bool,
        dw_creation_flags: Dword,
        lp_environment: *const core::ffi::c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoW,
        lp_process_information: *mut ProcessInformation,
    ) -> Bool;
    fn FreeSid(p_sid: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
}

#[link(name = "userenv")]
unsafe extern "system" {
    fn CreateAppContainerProfile(
        psz_app_container_name: *const u16,
        psz_display_name: *const u16,
        psz_description: *const u16,
        p_capabilities: *const core::ffi::c_void,
        dw_capability_count: Dword,
        pp_sid_app_container_sid: *mut *mut core::ffi::c_void,
    ) -> Hresult;
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: *const u16,
        ppsid_app_container_sid: *mut *mut core::ffi::c_void,
    ) -> Hresult;
    fn DeleteAppContainerProfile(psz_app_container_name: *const u16) -> Hresult;
}

/// Strong Win32 process metadata queried directly from the Windows kernel (R2.1-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win32ProcessInfo {
    pub alive: bool,
    pub creation_time_100ns: u64,
    pub full_image_path: String,
    pub memory_rss_kib: Option<u64>,
    /// Collision-resistant identity token combining 100ns creation FILETIME and full image path.
    pub identity: String,
}

/// Returns the authentic Windows System32 directory directly via `GetSystemDirectoryW`,
/// immune to `SystemRoot` / `WINDIR` environment variable spoofing (R2.1-05).
pub fn get_windows_system_directory() -> PathBuf {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as Dword) };
    if len > 0 && (len as usize) < buf.len() {
        PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]))
    } else {
        PathBuf::from(r"C:\Windows\System32")
    }
}

/// Queries live kernel liveness, 100ns creation timestamp, full executable path, and RSS
/// for `pid` without spawning `tasklist.exe` (R2.1-02).
pub fn query_windows_process_info(pid: u32) -> Option<Win32ProcessInfo> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let info = query_process_handle_info(h);
    unsafe {
        let _ = CloseHandle(h);
    }
    info
}

fn query_process_handle_info(h_process: Handle) -> Option<Win32ProcessInfo> {
    let mut exit_code: Dword = 0;
    let alive = if unsafe { GetExitCodeProcess(h_process, &mut exit_code) } != 0 {
        exit_code == STILL_ACTIVE
    } else {
        false
    };

    let mut creation = FileTime {
        dw_low_date_time: 0,
        dw_high_date_time: 0,
    };
    let mut exit = FileTime {
        dw_low_date_time: 0,
        dw_high_date_time: 0,
    };
    let mut kernel = FileTime {
        dw_low_date_time: 0,
        dw_high_date_time: 0,
    };
    let mut user = FileTime {
        dw_low_date_time: 0,
        dw_high_date_time: 0,
    };
    if unsafe { GetProcessTimes(h_process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0
    {
        return None;
    }
    let ct = creation.to_u64();

    let mut name_buf = vec![0u16; 1024];
    let mut name_len = name_buf.len() as Dword;
    let full_image_path = if unsafe {
        QueryFullProcessImageNameW(h_process, 0, name_buf.as_mut_ptr(), &mut name_len)
    } != 0
    {
        String::from_utf16_lossy(&name_buf[..name_len as usize])
    } else {
        String::new()
    };

    let mut mem: ProcessMemoryCounters = unsafe { zeroed() };
    mem.cb = size_of::<ProcessMemoryCounters>() as Dword;
    let memory_rss_kib = if unsafe {
        K32GetProcessMemoryInfo(h_process, &mut mem, size_of::<ProcessMemoryCounters>() as Dword)
    } != 0
    {
        Some((mem.working_set_size as u64) / 1024)
    } else {
        None
    };

    let normalized_path = full_image_path.to_ascii_lowercase();
    let identity = format!("win32-ct:{}:{}", ct, normalized_path);
    Some(Win32ProcessInfo {
        alive,
        creation_time_100ns: ct,
        full_image_path,
        memory_rss_kib,
        identity,
    })
}

/// Removes an AppContainer profile created by Renv via `DeleteAppContainerProfile`.
pub fn delete_appcontainer_profile(profile_name: &str) -> bool {
    let w = to_wide_null(profile_name);
    let hr = unsafe { DeleteAppContainerProfile(w.as_ptr()) };
    hr == 0
}

/// RAII NTFS read-only lock handle (`FILE_SHARE_READ` ONLY — denies concurrent write, delete,
/// and rename with `ERROR_SHARING_VIOLATION (32)`) held across SHA-256 verification and
/// `CreateProcessW`/`CreateProcessAsUserW` to close the Windows TOCTOU race window (R2.1-01).
#[derive(Debug)]
pub struct LockedExecutable {
    handle: Handle,
    sha256_hex: String,
}

impl LockedExecutable {
    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
}

impl Drop for LockedExecutable {
    fn drop(&mut self) {
        if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

/// Locks `path` against concurrent write/delete/rename and computes SHA-256 directly from the
/// locked kernel file handle (exposed for both internal spawn and R2.1 regression testing).
pub fn lock_executable_for_verify(path: &Path) -> Result<LockedExecutable> {
    let wpath = to_wide_null(path);
    // FILE_SHARE_READ only: allows CreateProcessW to map SEC_IMAGE while blocking ANY
    // concurrent write, truncate, delete, or rename with ERROR_SHARING_VIOLATION (32).
    let handle = unsafe {
        CreateFileW(
            wpath.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] cannot acquire read-only verification lock on '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ),
        });
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let mut bytes_read: Dword = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                buf.as_mut_ptr().cast(),
                buf.len() as Dword,
                &mut bytes_read,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(RenvError::io(path, err));
        }
        if bytes_read == 0 {
            break;
        }
        hasher.update(&buf[..bytes_read as usize]);
    }

    Ok(LockedExecutable {
        handle,
        sha256_hex: hasher.finalize_hex(),
    })
}

pub(crate) fn lock_and_verify_executable(
    path: &Path,
    expected_sha256: &str,
) -> Result<LockedExecutable> {
    let locked = lock_executable_for_verify(path)?;
    if !locked.sha256_hex.eq_ignore_ascii_case(expected_sha256) {
        return Err(RenvError::SecurityPolicyDenied {
            reason: format!(
                "[SEC-008] TOCTOU integrity mismatch for '{}': expected SHA-256 {} but observed {} on locked file handle",
                path.display(),
                &expected_sha256[..16.min(expected_sha256.len())],
                &locked.sha256_hex[..16.min(locked.sha256_hex.len())]
            ),
        });
    }
    Ok(locked)
}

/// Live Windows sandboxed process owning the process handle, Job Object handle, saved Job
/// limits (for detach preservation), and optional ephemeral AppContainer profile name.
#[derive(Debug)]
pub struct Win32SandboxedProcess {
    h_process: Handle,
    h_job: Option<Handle>,
    job_limits: JobObjectExtendedLimitInformation,
    appcontainer_profile: Option<String>,
    detached: bool,
    pid: u32,
    stdout: Option<File>,
    stderr: Option<File>,
}

// Handles are OS kernel objects safe to move across threads when ownership is exclusive.
unsafe impl Send for Win32SandboxedProcess {}

impl Win32SandboxedProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn appcontainer_profile_name(&self) -> Option<&str> {
        self.appcontainer_profile.as_deref()
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
        let wait_res = unsafe { WaitForSingleObject(self.h_process, 0) };
        match wait_res {
            WAIT_OBJECT_0 => {
                let mut code: Dword = 0;
                if unsafe { GetExitCodeProcess(self.h_process, &mut code) } != 0 {
                    Ok(Some(Some(code as i32)))
                } else {
                    Ok(Some(None))
                }
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn wait(&mut self) -> io::Result<Option<i32>> {
        let wait_res = unsafe { WaitForSingleObject(self.h_process, INFINITE) };
        if wait_res != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: Dword = 0;
        if unsafe { GetExitCodeProcess(self.h_process, &mut code) } != 0 {
            if code == STILL_ACTIVE {
                Ok(None)
            } else {
                Ok(Some(code as i32))
            }
        } else {
            Ok(None)
        }
    }

    pub fn kill_tree(&mut self) -> io::Result<()> {
        if let Some(job) = self.h_job {
            let ok = unsafe { TerminateJobObject(job, 1) };
            if ok != 0 {
                return Ok(());
            }
        }
        let ok = unsafe { TerminateProcess(self.h_process, 1) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Clears ONLY `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before dropping a detached process so
    /// the background process outlives Renv CLI while retaining ALL memory, process-count, and
    /// CPU-time Job Object limits for its entire lifetime (R2.1-03 fix).
    pub fn detach_job_handle(&mut self) {
        self.detached = true;
        if let Some(job) = self.h_job {
            let mut preserved = self.job_limits;
            preserved.basic_limit_information.limit_flags &= !JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let _ = unsafe {
                SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                    (&preserved as *const JobObjectExtendedLimitInformation).cast(),
                    size_of::<JobObjectExtendedLimitInformation>() as Dword,
                )
            };
        }
    }
}

impl Drop for Win32SandboxedProcess {
    fn drop(&mut self) {
        if let Some(job) = self.h_job.take() {
            unsafe {
                let _ = CloseHandle(job);
            }
        }
        if !self.h_process.is_null() && self.h_process != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.h_process);
            }
            self.h_process = null_mut();
        }
        // Clean up ephemeral per-execution AppContainer profile after process exits (R2.1-07).
        if !self.detached {
            if let Some(profile) = self.appcontainer_profile.take() {
                let _ = delete_appcontainer_profile(&profile);
            }
        }
    }
}

pub fn probe_capabilities() -> HostSandboxCapabilities {
    let mut mechanisms = Vec::new();
    let mut limitations = Vec::new();

    let job_ok = unsafe {
        let j = CreateJobObjectW(null(), null());
        if !j.is_null() {
            let _ = CloseHandle(j);
            true
        } else {
            false
        }
    };
    if job_ok {
        mechanisms.push(
            "windows-job-objects (process-tree kill-on-close, no-breakaway, memory/process/CPU limits)"
                .to_string(),
        );
    }

    let restricted_ok = create_restricted_token()
        .map(|tok| {
            unsafe {
                let _ = CloseHandle(tok);
            }
            true
        })
        .unwrap_or(false);
    if restricted_ok {
        mechanisms.push("windows-restricted-tokens (DISABLE_MAX_PRIVILEGE | LUA_TOKEN)".to_string());
    }

    // Probe AppContainer SID derivation without mutating persistent profiles.
    let appcontainer_ok = derive_appcontainer_sid("Renv.Sandbox.Probe", false)
        .map(|sid| {
            unsafe {
                let _ = FreeSid(sid);
            }
            true
        })
        .unwrap_or(false);
    if appcontainer_ok {
        mechanisms.push(
            "windows-appcontainer-api (per-execution ephemeral profile + 0 capabilities; requires ALL APPLICATION PACKAGES ACLs on target)"
                .to_string(),
        );
    }

    limitations.push(
        "Without AppContainer ACL grants on target executables/directories, Windows Job Objects + Restricted Tokens provide Partial isolation (process-tree, resource limits, privilege drop) without per-path filesystem or network isolation."
            .to_string(),
    );

    HostSandboxCapabilities {
        os: "windows".to_string(),
        supports_full_isolation: job_ok && appcontainer_ok,
        available_mechanisms: mechanisms,
        limitations,
        landlock_abi_version: None,
        bubblewrap_path: None,
        seccomp_available: false,
        windows_job_objects: job_ok,
        windows_restricted_tokens: restricted_ok,
        windows_appcontainer_api: appcontainer_ok,
        macos_seatbelt_available: false,
    }
}

pub fn spawn_windows_sandboxed(spec: &SandboxedSpawnSpec) -> Result<SandboxedChild> {
    let env_entries = build_sanitized_env(spec)?;
    let policy = &spec.policy;

    // R2.1-01: Acquire read-only no-write/no-delete lock and verify SHA-256 BEFORE spawning,
    // holding `_exe_lock` open across CreateProcessW / CreateProcessAsUserW!
    let _exe_lock = if let Some(ref expected) = spec.expected_sha256 {
        Some(lock_and_verify_executable(&spec.program, expected)?)
    } else {
        None
    };

    let mut active_protections = Vec::new();
    let mut missing_protections = Vec::new();
    let mut limitations = Vec::new();

    // 1. Create and configure Win32 Job Object
    let h_job = unsafe { CreateJobObjectW(null(), null()) };
    if h_job.is_null() {
        return Err(RenvError::ExecutionFailed {
            detail: format!("CreateJobObjectW failed: {}", io::Error::last_os_error()),
        });
    }

    let mut job_info: JobObjectExtendedLimitInformation = unsafe { zeroed() };
    let mut flags: Dword = 0;
    if policy.kill_on_close {
        if !spec.detach {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            active_protections.push("windows-job-kill-on-close".to_string());
        } else {
            limitations.push(
                "Detached execution disables KILL_ON_JOB_CLOSE so the child outlives Renv CLI, while retaining all Job Object memory/process/CPU limits."
                    .to_string(),
            );
        }
    }
    if let Some(mem) = policy.resources.max_memory_bytes {
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        job_info.process_memory_limit = mem as usize;
        active_protections.push(format!("windows-job-memory-limit({}B)", mem));
    }
    if let Some(max_procs) = policy.resources.max_processes {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        job_info.basic_limit_information.active_process_limit = max_procs;
        active_protections.push(format!("windows-job-active-process-limit({})", max_procs));
    }
    if let Some(cpu_secs) = policy.resources.max_cpu_time_secs {
        let ticks_100ns = (cpu_secs as i64).saturating_mul(10_000_000);
        flags |= JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_JOB_TIME;
        job_info.basic_limit_information.per_process_user_time_limit = ticks_100ns;
        job_info.basic_limit_information.per_job_user_time_limit = ticks_100ns;
        active_protections.push(format!("windows-job-cpu-time-limit({}s)", cpu_secs));
    }
    job_info.basic_limit_information.limit_flags = flags;

    if flags != 0 {
        let ok = unsafe {
            SetInformationJobObject(
                h_job,
                JOB_OBJECT_EXTENDED_LIMIT_INFO_CLASS,
                (&job_info as *const JobObjectExtendedLimitInformation).cast(),
                size_of::<JobObjectExtendedLimitInformation>() as Dword,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(h_job);
            }
            return Err(RenvError::ExecutionFailed {
                detail: format!("SetInformationJobObject failed: {}", err),
            });
        }
    }

    // 2. Determine whether AppContainer should be attempted
    let wants_fs = matches!(policy.filesystem, FilesystemPolicy::Restricted { .. });
    let wants_net_deny = policy.network == NetworkPolicy::Deny;
    let try_ac = policy.try_appcontainer
        || (policy.mode == SandboxMode::Strict && (wants_fs || wants_net_deny));

    let mut used_appcontainer = false;
    let mut active_ac_profile: Option<String> = None;
    let mut used_restricted_token = false;
    let mut backend_name = "windows-job-object".to_string();

    let mut spawn_result: std::result::Result<(ProcessInformation, Option<File>, Option<File>), io::Error> =
        Err(io::Error::new(io::ErrorKind::Other, "not spawned yet"));

    // 2a. Attempt per-execution ephemeral AppContainer when requested (R2.1-07)
    if try_ac {
        let seq = APPCONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let profile_name = format!("Renv.Sandbox.{}.{}", std::process::id(), seq);
        match spawn_in_appcontainer(spec, &env_entries, &profile_name) {
            Ok(res) => {
                used_appcontainer = true;
                active_ac_profile = Some(profile_name);
                backend_name = "windows-appcontainer+job-object".to_string();
                active_protections.push("windows-appcontainer-filesystem-isolation".to_string());
                if wants_net_deny {
                    active_protections.push("windows-appcontainer-network-denied".to_string());
                }
                active_protections.push("windows-appcontainer-low-privilege-sid".to_string());
                if let FilesystemPolicy::Restricted {
                    ref read_only,
                    ref read_write,
                } = policy.filesystem
                {
                    if !read_only.is_empty() || !read_write.is_empty() {
                        limitations.push(
                            "Windows AppContainer enforces global low-privilege filesystem isolation; custom --allow-ro/--allow-rw paths additionally require explicit NTFS ACLs for the AppContainer SID."
                                .to_string(),
                        );
                    }
                }
                spawn_result = Ok(res);
            }
            Err(err) => {
                // Clean up ephemeral profile immediately if creation succeeded before spawn failed.
                let _ = delete_appcontainer_profile(&profile_name);
                limitations.push(format!(
                    "Windows AppContainer launch unavailable for this target ({}); AppContainer requires ALL APPLICATION PACKAGES / container SID read+execute ACLs on the executable and parent paths.",
                    err
                ));
                if policy.mode == SandboxMode::Strict && (wants_fs || wants_net_deny) {
                    unsafe {
                        let _ = CloseHandle(h_job);
                    }
                    let mut missing = Vec::new();
                    if wants_fs {
                        missing.push("filesystem-isolation".to_string());
                    }
                    if wants_net_deny {
                        missing.push("network-isolation".to_string());
                    }
                    return Err(RenvError::SandboxUnsupported {
                        reason: format!("Windows AppContainer failed in strict mode: {}", err),
                        missing_protections: missing,
                    });
                }
            }
        }
    }

    // 2b. Otherwise spawn with Restricted Token (fail closed in Strict BEFORE calling CreateProcessW — R2.1-07!)
    if !used_appcontainer {
        if wants_fs {
            missing_protections
                .push("filesystem-isolation (requires AppContainer ACLs)".to_string());
        }
        if wants_net_deny {
            missing_protections
                .push("network-isolation (requires AppContainer or WFP)".to_string());
        }

        if policy.mode == SandboxMode::Strict && !missing_protections.is_empty() {
            unsafe {
                let _ = CloseHandle(h_job);
            }
            return Err(RenvError::SandboxUnsupported {
                reason: "Windows host could not enforce all requested strict sandbox protections"
                    .to_string(),
                missing_protections,
            });
        }

        if policy.drop_privileges {
            match create_restricted_token() {
                Ok(tok) => {
                    let res = spawn_with_token_suspended(spec, &env_entries, Some(tok));
                    unsafe {
                        let _ = CloseHandle(tok);
                    }
                    match res {
                        Ok(r) => {
                            used_restricted_token = true;
                            backend_name = "windows-restricted-token+job-object".to_string();
                            active_protections.push(
                                "windows-restricted-token(DISABLE_MAX_PRIVILEGE|LUA)".to_string(),
                            );
                            spawn_result = Ok(r);
                        }
                        Err(e) => {
                            missing_protections.push("privilege-restriction".to_string());
                            if policy.mode == SandboxMode::Strict {
                                unsafe {
                                    let _ = CloseHandle(h_job);
                                }
                                return Err(RenvError::SandboxUnsupported {
                                    reason: format!(
                                        "CreateProcessAsUserW with restricted token failed in strict mode: {}",
                                        e
                                    ),
                                    missing_protections,
                                });
                            }
                            limitations.push(format!(
                                "CreateProcessAsUserW with restricted token failed ({}); fell back to standard token with Job Object in BestEffort mode.",
                                e
                            ));
                            spawn_result = spawn_with_token_suspended(spec, &env_entries, None);
                        }
                    }
                }
                Err(e) => {
                    missing_protections.push("privilege-restriction".to_string());
                    if policy.mode == SandboxMode::Strict {
                        unsafe {
                            let _ = CloseHandle(h_job);
                        }
                        return Err(RenvError::SandboxUnsupported {
                            reason: format!("CreateRestrictedToken failed in strict mode: {}", e),
                            missing_protections,
                        });
                    }
                    limitations.push(format!("CreateRestrictedToken failed ({})", e));
                    spawn_result = spawn_with_token_suspended(spec, &env_entries, None);
                }
            }
        } else {
            spawn_result = spawn_with_token_suspended(spec, &env_entries, None);
        }
    }

    let (pi, stdout_file, stderr_file) = match spawn_result {
        Ok(v) => v,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(h_job);
            }
            if let Some(ref prof) = active_ac_profile {
                let _ = delete_appcontainer_profile(prof);
            }
            return Err(RenvError::ExecutionFailed {
                detail: format!(
                    "failed to spawn '{}' in Windows sandbox: {}",
                    spec.program.display(),
                    e
                ),
            });
        }
    };

    // 3. Assign suspended process to Job Object BEFORE executing its first instruction (zero race!)
    let assigned = unsafe { AssignProcessToJobObject(h_job, pi.h_process) };
    if assigned == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = TerminateProcess(pi.h_process, 1);
            let _ = CloseHandle(pi.h_thread);
            let _ = CloseHandle(pi.h_process);
            let _ = CloseHandle(h_job);
        }
        if let Some(ref prof) = active_ac_profile {
            let _ = delete_appcontainer_profile(prof);
        }
        return Err(RenvError::ExecutionFailed {
            detail: format!("AssignProcessToJobObject failed: {}", err),
        });
    }

    // Capture strong Windows process identity (100ns creation FILETIME + full image path)
    // directly from `pi.h_process` BEFORE ResumeThread so even fast-exiting children have exact identity!
    let process_identity = query_process_handle_info(pi.h_process).map(|i| i.identity);

    // 4. Resume main thread now that Job Object + Token/AppContainer are locked in place
    let resume = unsafe { ResumeThread(pi.h_thread) };
    unsafe {
        let _ = CloseHandle(pi.h_thread);
    }
    if resume == u32::MAX {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = TerminateJobObject(h_job, 1);
            let _ = CloseHandle(pi.h_process);
            let _ = CloseHandle(h_job);
        }
        if let Some(ref prof) = active_ac_profile {
            let _ = delete_appcontainer_profile(prof);
        }
        return Err(RenvError::ExecutionFailed {
            detail: format!("ResumeThread failed: {}", err),
        });
    }

    // Now safe to release `_exe_lock`: kernel has already mapped the verified PE image section.
    drop(_exe_lock);

    if !used_appcontainer && (wants_fs || wants_net_deny) {
        limitations.push(
            "Only Job Object and Restricted Token protections are active; filesystem and network access remain governed by standard Windows user ACLs."
                .to_string(),
        );
    } else if !used_appcontainer && used_restricted_token {
        limitations.push(
            "Active Windows sandbox enforces Job Object limits + Restricted Token (no AppContainer filesystem/network boundary requested)."
                .to_string(),
        );
    }

    let enforcement = compute_enforcement_level(&active_protections, &missing_protections);
    let report = SandboxStatusReport {
        requested_mode: policy.mode,
        enforcement,
        backend: backend_name,
        active_protections,
        missing_protections,
        limitations,
    };

    Ok(SandboxedChild {
        inner: SandboxedChildInner::Win32(Win32SandboxedProcess {
            h_process: pi.h_process,
            h_job: Some(h_job),
            job_limits: job_info,
            appcontainer_profile: active_ac_profile,
            detached: spec.detach,
            pid: pi.dw_process_id,
            stdout: stdout_file,
            stderr: stderr_file,
        }),
        report,
        process_identity,
    })
}

fn create_restricted_token() -> io::Result<Handle> {
    let mut current: Handle = null_mut();
    let access = TOKEN_DUPLICATE
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_QUERY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut current) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut restricted: Handle = null_mut();
    let ok = unsafe {
        CreateRestrictedToken(
            current,
            DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        )
    };
    unsafe {
        let _ = CloseHandle(current);
    }
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(restricted)
    }
}

fn derive_appcontainer_sid(
    profile_name: &str,
    create_if_missing: bool,
) -> io::Result<*mut core::ffi::c_void> {
    let name = to_wide_null(profile_name);
    let display = to_wide_null("Renv Application Sandbox");
    let desc = to_wide_null("Per-execution AppContainer profile managed by Renv");
    let mut sid: *mut core::ffi::c_void = null_mut();

    if create_if_missing {
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                display.as_ptr(),
                desc.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == 0 && !sid.is_null() {
            return Ok(sid);
        }
        if hr != HRESULT_ERROR_ALREADY_EXISTS {
            return Err(io::Error::from_raw_os_error(hr));
        }
    }

    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name.as_ptr(), &mut sid) };
    if hr == 0 && !sid.is_null() {
        Ok(sid)
    } else {
        Err(io::Error::from_raw_os_error(hr))
    }
}

fn spawn_in_appcontainer(
    spec: &SandboxedSpawnSpec,
    env_entries: &[(String, String)],
    profile_name: &str,
) -> io::Result<(ProcessInformation, Option<File>, Option<File>)> {
    // Zero capabilities passed => no internetClient, no privateNetworkClientServer, no removable storage!
    let sid = derive_appcontainer_sid(profile_name, true)?;
    let mut sec_caps = SecurityCapabilities {
        app_container_sid: sid,
        capabilities: null_mut(),
        capability_count: 0,
        reserved: 0,
    };

    let mut attr_size: usize = 0;
    unsafe {
        let _ = InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
    }
    if attr_size == 0 {
        unsafe {
            let _ = FreeSid(sid);
        }
        return Err(io::Error::last_os_error());
    }

    let mut attr_buf = vec![0u8; attr_size];
    let attr_ptr = attr_buf.as_mut_ptr().cast::<core::ffi::c_void>();
    if unsafe { InitializeProcThreadAttributeList(attr_ptr, 1, 0, &mut attr_size) } == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = FreeSid(sid);
        }
        return Err(err);
    }

    let upd = unsafe {
        UpdateProcThreadAttribute(
            attr_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            (&mut sec_caps as *mut SecurityCapabilities).cast(),
            size_of::<SecurityCapabilities>(),
            null_mut(),
            null_mut(),
        )
    };
    if upd == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            DeleteProcThreadAttributeList(attr_ptr);
            let _ = FreeSid(sid);
        }
        return Err(err);
    }

    let res = spawn_core_win32(spec, env_entries, None, Some(attr_ptr));

    unsafe {
        DeleteProcThreadAttributeList(attr_ptr);
        let _ = FreeSid(sid);
    }
    res
}

fn spawn_with_token_suspended(
    spec: &SandboxedSpawnSpec,
    env_entries: &[(String, String)],
    token: Option<Handle>,
) -> io::Result<(ProcessInformation, Option<File>, Option<File>)> {
    spawn_core_win32(spec, env_entries, token, None)
}

fn spawn_core_win32(
    spec: &SandboxedSpawnSpec,
    env_entries: &[(String, String)],
    token: Option<Handle>,
    attr_list: Option<*mut core::ffi::c_void>,
) -> io::Result<(ProcessInformation, Option<File>, Option<File>)> {
    let app_w = to_wide_null(&spec.program);
    let mut cmdline_w = build_windows_cmdline(&spec.program, &spec.args);
    let env_block = build_windows_env_block(env_entries);
    let cwd_w = spec.working_dir.as_ref().map(to_wide_null);

    let (stdin_h, stdout_h, stderr_h, stdout_read, stderr_read, child_handles_to_close) =
        setup_win32_stdio(spec)?;

    let mut si_ex: StartupInfoExW = unsafe { zeroed() };
    si_ex.startup_info.cb = if attr_list.is_some() {
        size_of::<StartupInfoExW>() as Dword
    } else {
        size_of::<StartupInfoW>() as Dword
    };
    si_ex.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si_ex.startup_info.h_std_input = stdin_h;
    si_ex.startup_info.h_std_output = stdout_h;
    si_ex.startup_info.h_std_error = stderr_h;
    if let Some(attrs) = attr_list {
        si_ex.lp_attribute_list = attrs;
    }

    let mut creation_flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
    if attr_list.is_some() {
        creation_flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    let mut pi: ProcessInformation = unsafe { zeroed() };
    let cwd_ptr = cwd_w.as_ref().map_or(null(), |v| v.as_ptr());
    let env_ptr = env_block.as_ptr().cast::<core::ffi::c_void>();

    let ok = if let Some(tok) = token {
        unsafe {
            CreateProcessAsUserW(
                tok,
                app_w.as_ptr(),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                1,
                creation_flags,
                env_ptr,
                cwd_ptr,
                &si_ex.startup_info,
                &mut pi,
            )
        }
    } else {
        unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmdline_w.as_mut_ptr(),
                null(),
                null(),
                1,
                creation_flags,
                env_ptr,
                cwd_ptr,
                &si_ex.startup_info,
                &mut pi,
            )
        }
    };

    for h in child_handles_to_close {
        unsafe {
            let _ = CloseHandle(h);
        }
    }

    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((pi, stdout_read, stderr_read))
}

fn setup_win32_stdio(
    spec: &SandboxedSpawnSpec,
) -> io::Result<(Handle, Handle, Handle, Option<File>, Option<File>, Vec<Handle>)> {
    let mut to_close = Vec::new();
    let sa_inherit = SecurityAttributes {
        n_length: size_of::<SecurityAttributes>() as Dword,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };

    if spec.capture_output {
        let nul = open_nul_inheritable(&sa_inherit)?;
        to_close.push(nul);

        let (out_r, out_w) = create_inheritable_write_pipe(&sa_inherit)?;
        to_close.push(out_w);
        let (err_r, err_w) = create_inheritable_write_pipe(&sa_inherit)?;
        to_close.push(err_w);

        let out_file = unsafe { File::from_raw_handle(out_r as RawHandle) };
        let err_file = unsafe { File::from_raw_handle(err_r as RawHandle) };
        Ok((nul, out_w, err_w, Some(out_file), Some(err_file), to_close))
    } else if spec.detach {
        let nul = open_nul_inheritable(&sa_inherit)?;
        to_close.push(nul);
        Ok((nul, nul, nul, None, None, to_close))
    } else {
        let stdin_h = unsafe { GetStdHandle((-10i32) as Dword) };
        let stdout_h = unsafe { GetStdHandle((-11i32) as Dword) };
        let stderr_h = unsafe { GetStdHandle((-12i32) as Dword) };
        Ok((stdin_h, stdout_h, stderr_h, None, None, to_close))
    }
}

fn open_nul_inheritable(sa: &SecurityAttributes) -> io::Result<Handle> {
    let nul_w = to_wide_null("NUL");
    let h = unsafe { CreateFileW(nul_w.as_ptr(), 0xC000_0000, 3, sa, 3, 0, null_mut()) };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(h)
    }
}

fn create_inheritable_write_pipe(sa: &SecurityAttributes) -> io::Result<(Handle, Handle)> {
    let mut read_h: Handle = null_mut();
    let mut write_h: Handle = null_mut();
    if unsafe { CreatePipe(&mut read_h, &mut write_h, sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { SetHandleInformation(read_h, HANDLE_FLAG_INHERIT, 0) } == 0 {
        let err = io::Error::last_os_error();
        unsafe {
            let _ = CloseHandle(read_h);
            let _ = CloseHandle(write_h);
        }
        return Err(err);
    }
    Ok((read_h, write_h))
}

fn to_wide_null<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn build_windows_cmdline(program: &Path, args: &[String]) -> Vec<u16> {
    let mut out = String::new();
    push_win32_arg(&mut out, &program.to_string_lossy());
    for arg in args {
        out.push(' ');
        push_win32_arg(&mut out, arg);
    }
    to_wide_null(out)
}

fn push_win32_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn build_windows_env_block(entries: &[(String, String)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &str)> = entries
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

    let mut block = Vec::new();
    for (k, v) in sorted {
        block.extend(OsStr::new(k).encode_wide());
        block.push(b'=' as u16);
        block.extend(OsStr::new(v).encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win64_abi_struct_sizes_match() {
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<JobObjectExtendedLimitInformation>(), 144);
            assert_eq!(size_of::<ProcessMemoryCounters>(), 72);
        }
    }

    #[test]
    fn quotes_windows_arguments_safely() {
        let mut s = String::new();
        push_win32_arg(&mut s, r#"a "b" c\"#);
        assert_eq!(s, r#""a \"b\" c\\""#);
    }

    #[test]
    fn queries_real_system_dir_and_current_process_identity() {
        let sys = get_windows_system_directory();
        assert!(sys.is_dir(), "expected valid System32 dir, got {:?}", sys);
        let info = query_windows_process_info(std::process::id()).expect("query self process");
        assert!(info.alive);
        assert!(info.creation_time_100ns > 0);
        assert!(info.identity.starts_with("win32-ct:"));
        assert!(info.memory_rss_kib.is_some());
    }
}
