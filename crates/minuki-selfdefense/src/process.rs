//! OS-level process hardening against same-user malware tampering, debugging, and termination.

use crate::{TamperAlert, TamperKind};

/// Summary of OS process self-defense measures applied at daemon startup.
#[derive(Debug, Clone, Default)]
pub struct HardeningStatus {
    pub anti_ptrace_or_dacl_applied: bool,
    pub no_new_privs_applied: bool,
    pub notes: Vec<String>,
}

/// Apply OS-level self-defense hardening to the current Minuki daemon process.
///
/// - **Linux:** sets `PR_SET_DUMPABLE = 0` (blocks same-user `ptrace` attach, `/proc/<pid>/mem`
///   reads/writes, and core dumps) and `PR_SET_NO_NEW_PRIVS = 1`.
/// - **Windows:** replaces the process DACL with a restrictive DACL via `SetSecurityInfo`
///   (`PROTECTED_DACL_SECURITY_INFORMATION`) denying `PROCESS_TERMINATE`, `PROCESS_SUSPEND_RESUME`,
///   `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, and `WRITE_DAC` to non-elevated malware.
pub fn harden_current_process() -> HardeningStatus {
    #[cfg(target_os = "linux")]
    {
        harden_linux()
    }

    #[cfg(windows)]
    {
        harden_windows()
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        HardeningStatus {
            anti_ptrace_or_dacl_applied: false,
            no_new_privs_applied: false,
            notes: vec!["platform does not expose Linux prctl or Windows DACL hardening".to_string()],
        }
    }
}

/// Detect whether an external debugger / tracer is currently attached to this process.
pub fn detect_debugger_attached() -> Option<TamperAlert> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("TracerPid:") {
                    if let Ok(tpid) = rest.trim().parse::<u32>() {
                        if tpid != 0 {
                            return Some(TamperAlert::new(
                                TamperKind::DebuggerAttached,
                                format!("proc_self_status_tracer_pid={tpid}"),
                            ));
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn harden_linux() -> HardeningStatus {
    let mut st = HardeningStatus::default();

    // SAFETY: prctl(PR_SET_DUMPABLE, 0) and prctl(PR_SET_NO_NEW_PRIVS, 1) are safe process-local
    // kernel attribute calls with no pointer arguments.
    let rc_dump = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc_dump == 0 {
        st.anti_ptrace_or_dacl_applied = true;
        st.notes.push("linux prctl(PR_SET_DUMPABLE, 0) enabled".to_string());
    } else {
        st.notes.push(format!("PR_SET_DUMPABLE failed: rc={rc_dump}"));
    }

    let rc_nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc_nnp == 0 {
        st.no_new_privs_applied = true;
        st.notes.push("linux prctl(PR_SET_NO_NEW_PRIVS, 1) enabled".to_string());
    }

    st
}

/// On Linux, verify `PR_GET_DUMPABLE == 0`.
#[cfg(target_os = "linux")]
pub fn is_dumpable_disabled() -> bool {
    // SAFETY: prctl(PR_GET_DUMPABLE) takes no pointer arguments and returns 0/1/2.
    unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) == 0 }
}

#[cfg(windows)]
fn harden_windows() -> HardeningStatus {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut st = HardeningStatus::default();

    // Protected DACL SDDL:
    // - SY (SYSTEM) and BA (Built-in Administrators): GA (Generic All)
    // - WD (Everyone / logged-in standard user): 0x00101000 = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    // Strips PROCESS_TERMINATE, PROCESS_SUSPEND_RESUME, PROCESS_VM_WRITE, PROCESS_VM_OPERATION, WRITE_DAC.
    let sddl: Vec<u16> = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;WD)\0"
        .encode_utf16()
        .collect();

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        st.notes
            .push("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
        return st;
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl = std::ptr::null_mut();
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if got_dacl != 0 && dacl_present != 0 && !dacl.is_null() {
        let rc = unsafe {
            SetSecurityInfo(
                GetCurrentProcess(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            )
        };
        if rc == ERROR_SUCCESS {
            st.anti_ptrace_or_dacl_applied = true;
            st.notes.push(
                "windows restrictive process DACL applied (TERMINATE/VM_WRITE stripped)".to_string(),
            );
        } else {
            st.notes.push(format!("SetSecurityInfo failed: win32={rc}"));
        }
    }

    unsafe {
        LocalFree(sd);
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_hardening_and_debugger_check_succeed() {
        let st = harden_current_process();
        #[cfg(target_os = "linux")]
        {
            assert!(st.anti_ptrace_or_dacl_applied, "notes: {:?}", st.notes);
            assert!(is_dumpable_disabled());
        }
        #[cfg(windows)]
        {
            assert!(st.anti_ptrace_or_dacl_applied, "notes: {:?}", st.notes);
        }
        assert!(detect_debugger_attached().is_none());
    }
}
