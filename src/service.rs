//! Windows Service Control Manager (SCM) Integration for Kavach-NPU.
//!
//! Implements the background service lifecycle conforming to enterprise EDR requirements:
//! - Automated launch on Windows boot under NT AUTHORITY\SYSTEM.
//! - SCM status reporting: SERVICE_START_PENDING -> SERVICE_RUNNING -> SERVICE_STOP_PENDING -> SERVICE_STOPPED.
//! - Graceful shutdown and stop handler with clean WFP dynamic filter teardown.
//! - CLI control commands for install, uninstall, start, stop, and status querying.

use std::sync::atomic::AtomicBool;

pub const SERVICE_NAME: &str = "KavachNpuSentinel";
pub const SERVICE_DISPLAY_NAME: &str = "Kavach-NPU (कवच) Hardware-Enforced EDR Sentinel";
pub const SERVICE_DESCRIPTION: &str = "Hardware-accelerated Zero-Trust EDR utilizing AMD XDNA NPU for real-time ransomware, C2, and cross-boundary threat containment.";

/// Bounded drill TTL (seconds) for opt-in Phase 4 broker suspend and quarantine defaults.
pub const DEFAULT_DRILL_TTL_SECONDS: u32 = 30;

/// Global shutdown signal accessed by the service control handler.
pub static SERVICE_RUNNING: AtomicBool = AtomicBool::new(true);

#[cfg(windows)]
pub mod win_service {
    use super::*;
    use std::ptr;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::mpsc;
    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_RUNNING as SCM_SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
        SetServiceStatus, StartServiceCtrlDispatcherW,
    };

    static STATUS_HANDLE: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(ptr::null_mut());

    /// Encodes a standard string into a null-terminated UTF-16 wide string.
    pub fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Updates the service status with Windows Service Control Manager.
    fn update_service_status(
        handle: *mut std::ffi::c_void,
        current_state: u32,
        controls_accepted: u32,
        win32_exit_code: u32,
        wait_hint_ms: u32,
    ) -> bool {
        if handle.is_null() {
            return false;
        }

        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: current_state,
            dwControlsAccepted: controls_accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };

        unsafe { SetServiceStatus(handle, &status) != 0 }
    }

    /// SCM control handler callback.
    unsafe extern "system" fn service_control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                SERVICE_RUNNING.store(false, Ordering::SeqCst);
                let handle = STATUS_HANDLE.load(Ordering::SeqCst);
                update_service_status(handle, SERVICE_STOP_PENDING, 0, NO_ERROR, 10_000);
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => ERROR_CALL_NOT_IMPLEMENTED,
        }
    }

    /// ServiceMain entrypoint called by SCM when the service is started.
    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let service_name_wide = to_wide_null(SERVICE_NAME);
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                service_name_wide.as_ptr(),
                Some(service_control_handler),
                ptr::null_mut(),
            )
        };

        if handle.is_null() {
            return;
        }
        STATUS_HANDLE.store(handle, Ordering::SeqCst);

        // 1. Report START_PENDING
        update_service_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 5_000);

        // 2. Report RUNNING with STOP and SHUTDOWN controls accepted
        update_service_status(
            handle,
            SCM_SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            NO_ERROR,
            0,
        );

        // 3. Launch Sentinel Daemon loop on worker thread
        let (tx, rx) = mpsc::channel();
        let daemon_thread = std::thread::spawn(move || {
            let config = kavach_core::config::KavachConfig::safe_defaults();
            crate::run_live_sentinel_daemon_ext(&config, true, 0);
            let _ = tx.send(());
        });

        // 4. Poll running flag until SCM signals STOP / SHUTDOWN
        while SERVICE_RUNNING.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        // 5. Report STOP_PENDING while shutting down
        update_service_status(handle, SERVICE_STOP_PENDING, 0, NO_ERROR, 5_000);

        // Wait for worker thread to exit cleanly (max 5s)
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = daemon_thread.join();

        // 6. Report STOPPED
        update_service_status(handle, SERVICE_STOPPED, 0, NO_ERROR, 0);
    }

    /// Main entry point when invoked as a Windows Service (`kavach-npu service run`).
    pub fn run_service_dispatcher() -> Result<(), String> {
        let service_name_wide = to_wide_null(SERVICE_NAME);
        let service_table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: service_name_wide.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];

        unsafe {
            if StartServiceCtrlDispatcherW(service_table.as_ptr()) != 0 {
                Ok(())
            } else {
                let err = std::io::Error::last_os_error();
                Err(format!("StartServiceCtrlDispatcherW failed: {}", err))
            }
        }
    }
}

/// SCM service management commands (Windows).
#[cfg(windows)]
pub mod manager {
    use super::*;
    use std::process::Command;

    /// Installs the Kavach-NPU Sentinel as an auto-start Windows Service.
    pub fn install_service(binary_path: Option<&str>) -> Result<String, String> {
        let current_exe = match binary_path {
            Some(p) => std::path::PathBuf::from(p),
            None => std::env::current_exe()
                .map_err(|e| format!("Failed to get current exe path: {}", e))?,
        };

        let bin_str = current_exe
            .to_str()
            .ok_or("Invalid executable path string")?;
        let bin_cmd = format!("\"{}\" service run", bin_str);

        // 1. Create service via sc.exe
        let create_output = Command::new("sc.exe")
            .args([
                "create",
                SERVICE_NAME,
                &format!("binPath= {}", bin_cmd),
                "start= auto",
                &format!("DisplayName= {}", SERVICE_DISPLAY_NAME),
            ])
            .output()
            .map_err(|e| format!("Failed to execute sc.exe create: {}", e))?;

        if !create_output.status.success() {
            let stderr = String::from_utf8_lossy(&create_output.stderr);
            let stdout = String::from_utf8_lossy(&create_output.stdout);
            return Err(format!("sc create failed: {} {}", stdout, stderr));
        }

        // 2. Set service description
        let _ = Command::new("sc.exe")
            .args(["description", SERVICE_NAME, SERVICE_DESCRIPTION])
            .output();

        // 3. Set recovery restart actions (restart after 5s, 10s, 60s)
        let _ = Command::new("sc.exe")
            .args([
                "failure",
                SERVICE_NAME,
                "reset= 86400",
                "actions= restart/5000/restart/10000/restart/60000",
            ])
            .output();

        Ok(format!(
            "Service '{}' successfully installed (Auto-Start, Recovery enabled).\nBinary: {}",
            SERVICE_NAME, bin_cmd
        ))
    }

    pub fn install_service_with_options(
        binary_path: Option<&str>,
        _broker_binary_path: Option<&str>,
        _with_broker: bool,
        _suspend_ttl_secs: u32,
        _quarantine_ttl_secs: u32,
    ) -> Result<String, String> {
        install_service(binary_path)
    }

    /// Uninstalls and removes the Kavach-NPU Sentinel Windows Service.
    pub fn uninstall_service() -> Result<String, String> {
        // Stop the service first if running
        let _ = stop_service();

        let output = Command::new("sc.exe")
            .args(["delete", SERVICE_NAME])
            .output()
            .map_err(|e| format!("Failed to execute sc.exe delete: {}", e))?;

        if output.status.success() {
            Ok(format!(
                "Service '{}' successfully uninstalled.",
                SERVICE_NAME
            ))
        } else {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("sc delete failed: {} {}", stdout, stderr))
        }
    }

    /// Starts the Kavach-NPU Sentinel Windows Service.
    pub fn start_service() -> Result<String, String> {
        let output = Command::new("sc.exe")
            .args(["start", SERVICE_NAME])
            .output()
            .map_err(|e| format!("Failed to execute sc.exe start: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() {
            Ok(format!(
                "Service '{}' start signal dispatched:\n{}",
                SERVICE_NAME,
                stdout.trim()
            ))
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("sc start failed: {} {}", stdout, stderr))
        }
    }

    /// Sends a graceful stop signal to the Kavach-NPU Sentinel Windows Service.
    pub fn stop_service() -> Result<String, String> {
        let output = Command::new("sc.exe")
            .args(["stop", SERVICE_NAME])
            .output()
            .map_err(|e| format!("Failed to execute sc.exe stop: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() {
            Ok(format!(
                "Service '{}' stop signal dispatched:\n{}",
                SERVICE_NAME,
                stdout.trim()
            ))
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(format!("sc stop failed: {} {}", stdout, stderr))
        }
    }

    /// Queries the current status of the Kavach-NPU Sentinel Windows Service.
    pub fn query_status() -> Result<String, String> {
        let output = Command::new("sc.exe")
            .args(["query", SERVICE_NAME])
            .output()
            .map_err(|e| format!("Failed to execute sc.exe query: {}", e))?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if output.status.success() {
            Ok(stdout.trim().to_string())
        } else if stdout.contains("1060") || stderr.contains("1060") {
            Ok(format!(
                "Service '{}' is NOT installed.\nTo install, run: kavach-npu service install",
                SERVICE_NAME
            ))
        } else {
            Err(format!("Service query failed: {} {}", stdout, stderr))
        }
    }
}

/// Linux split `systemd` unit generator and lifecycle manager per ADR 010.
#[cfg(target_os = "linux")]
pub mod linux_service {
    use std::path::Path;

    pub const OBSERVER_UNIT: &str = "kavach-observer.service";
    pub const FANOTIFY_UNIT: &str = "kavach-fanotify-collector.service";
    pub const EBPF_UNIT: &str = "kavach-ebpf-collector.service";
    pub const NOTIFY_USER_UNIT: &str = "kavach-notify.service";
    pub const BROKER_SOCKET_UNIT: &str = "kavach-broker.socket";
    pub const BROKER_SERVICE_UNIT: &str = "kavach-broker.service";
    pub const DEFAULT_BIN_INSTALL_PATH: &str = "/usr/local/bin/kavach-npu";
    pub const DEFAULT_BROKER_BIN_INSTALL_PATH: &str = "/usr/local/bin/kavach-broker";
    pub const DEFAULT_INSTALL_LIB_DIR: &str = "/usr/local/lib/kavach";
    pub const DEFAULT_EBPF_INSTALL_OBJ: &str = "/usr/local/lib/kavach/kavach_probes.bpf.o";
    pub const DEFAULT_EBPF_SRC_OBJ: &str = "kavach-ebpf/target/kavach_probes.bpf.o";
    pub const DEFAULT_ACTIVE_MODELS_DIR: &str = "models/active";
    pub const DEFAULT_ALLOWLIST_PATH: &str = "policy/allowlist.json";
    pub const DEFAULT_BROKER_SOCKET_PATH: &str = "/run/kavach/broker.sock";
    pub const DEFAULT_DRILL_TTL_SECONDS: u32 = super::DEFAULT_DRILL_TTL_SECONDS;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LinuxUnitSpec {
        pub filename: &'static str,
        pub is_user_unit: bool,
        pub content: String,
    }

    /// Generates the 4 hardened split `systemd` units for Linux Observer Mode.
    pub fn render_systemd_units(bin_path: &Path, ebpf_obj_path: &Path) -> Vec<LinuxUnitSpec> {
        render_systemd_units_with_broker_opts(
            bin_path,
            ebpf_obj_path,
            None,
            DEFAULT_DRILL_TTL_SECONDS,
        )
    }

    /// Generates split `systemd` units, wiring opt-in Protocol v2 `--broker-socket` ONLY when requested.
    pub fn render_systemd_units_with_broker_opts(
        bin_path: &Path,
        ebpf_obj_path: &Path,
        broker_socket_path: Option<&str>,
        quarantine_ttl_secs: u32,
    ) -> Vec<LinuxUnitSpec> {
        let bin = bin_path.display();
        let ebpf_obj = ebpf_obj_path.display();
        let work_dir = ebpf_obj_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(DEFAULT_INSTALL_LIB_DIR))
            .display();
        let observer_after = match broker_socket_path {
            Some(_) => "systemd-journald.service kavach-broker.socket",
            None => "systemd-journald.service",
        };
        let observer_exec = match broker_socket_path {
            Some(sock) => {
                format!(
                    "{bin} service run --broker-socket {sock} --quarantine-ttl-secs {quarantine_ttl_secs}"
                )
            }
            None => format!("{bin} service run"),
        };

        let observer = format!(
            r#"[Unit]
Description=Kavach-NPU Linux Observer Sentinel (Unprivileged Detector)
After={observer_after}
Wants={observer_after}

[Service]
Type=simple
User=kavach
Group=kavach
SupplementaryGroups=render systemd-journal
WorkingDirectory={work_dir}
RuntimeDirectory=kavach
RuntimeDirectoryMode=0750
StateDirectory=kavach
StateDirectoryMode=0750
Environment=KAVACH_OBSERVER_SOCKET=/run/kavach/observer.sock
Environment=KAVACH_ALERT_SOCKET=/run/kavach/alerts.sock
Environment=KAVACH_FANOTIFY_SOCKET=/run/kavach/fanotify.sock
Environment=KAVACH_EBPF_SOCKET=/run/kavach/ebpf.sock
ExecStart={observer_exec}
Restart=on-failure
RestartSec=5s
TimeoutStopSec=10s
MemoryMax=75M
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=no
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
"#
        );

        let fanotify = format!(
            r#"[Unit]
Description=Kavach-NPU Isolated fanotify Filesystem Collector
BindsTo=kavach-observer.service
After=kavach-observer.service

[Service]
Type=simple
User=kavach
Group=kavach
Environment=KAVACH_FANOTIFY_SOCKET=/run/kavach/fanotify.sock
ExecStart={bin} fanotify-collector --socket /run/kavach/fanotify.sock --continuous
Restart=on-failure
RestartSec=5s
TimeoutStopSec=10s
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH
AmbientCapabilities=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH
ProtectSystem=strict
ReadOnlyPaths=/
ReadWritePaths=/run/kavach
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service fanotify_init fanotify_mark
SystemCallErrorNumber=EPERM
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
"#
        );

        let ebpf = format!(
            r#"[Unit]
Description=Kavach-NPU Isolated eBPF Tracepoint Collector
BindsTo=kavach-observer.service
After=kavach-observer.service

[Service]
Type=simple
User=kavach
Group=kavach
Environment=KAVACH_EBPF_SOCKET=/run/kavach/ebpf.sock
ExecStart={bin} ebpf-collector --obj {ebpf_obj} --socket /run/kavach/ebpf.sock --continuous
Restart=on-failure
RestartSec=5s
TimeoutStopSec=10s
LimitMEMLOCK=infinity
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
AmbientCapabilities=CAP_BPF CAP_PERFMON
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service bpf
SystemCallErrorNumber=EPERM
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
"#
        );

        let notify = format!(
            r#"[Unit]
Description=Kavach-NPU User-Session Desktop Alert Notifier
After=graphical-session.target

[Service]
Type=simple
Environment=KAVACH_ALERT_SOCKET=/run/kavach/alerts.sock
ExecStart={bin} notify-agent --socket /run/kavach/alerts.sock
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX

[Install]
WantedBy=graphical-session.target
"#
        );

        vec![
            LinuxUnitSpec {
                filename: OBSERVER_UNIT,
                is_user_unit: false,
                content: observer,
            },
            LinuxUnitSpec {
                filename: FANOTIFY_UNIT,
                is_user_unit: false,
                content: fanotify,
            },
            LinuxUnitSpec {
                filename: EBPF_UNIT,
                is_user_unit: false,
                content: ebpf,
            },
            LinuxUnitSpec {
                filename: NOTIFY_USER_UNIT,
                is_user_unit: true,
                content: notify,
            },
        ]
    }

    /// Generates opt-in Phase 4 `kavach-broker.socket` and `kavach-broker.service` units.
    pub fn render_broker_systemd_units(broker_bin_path: &Path) -> Vec<LinuxUnitSpec> {
        render_broker_systemd_units_with_ttl(broker_bin_path, DEFAULT_DRILL_TTL_SECONDS)
    }

    /// Generates opt-in Phase 4 `kavach-broker.socket` and `kavach-broker.service` units with explicit suspend TTL.
    pub fn render_broker_systemd_units_with_ttl(
        broker_bin_path: &Path,
        suspend_ttl_secs: u32,
    ) -> Vec<LinuxUnitSpec> {
        let bin = broker_bin_path.display();
        let lib_dir = DEFAULT_INSTALL_LIB_DIR;
        let socket_unit = r#"[Unit]
Description=Kavach-NPU Privileged Broker Socket Activation

[Socket]
ListenStream=/run/kavach/broker.sock
SocketUser=kavach
SocketGroup=kavach
SocketMode=0660
DirectoryMode=0750
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"#
        .to_string();

        let service_unit = format!(
            r#"[Unit]
Description=Kavach-NPU Privileged Enforcement Broker (Active Containment)
Requires=kavach-broker.socket
After=kavach-broker.socket

[Service]
Type=simple
WorkingDirectory={lib_dir}
ExecStart={bin} --socket /run/kavach/broker.sock --allow-user kavach --suspend-ttl-secs {suspend_ttl_secs}
ExecStopPost=-/usr/sbin/nft delete table inet kavach
Restart=on-failure
RestartSec=5s
TimeoutStopSec=10s
NoNewPrivileges=yes
# CAP_SYS_PTRACE is required under kernel.yama.ptrace_scope=1 so the broker can readlink/open
# /proc/<pid>/exe on non-root target processes for is_protected_system_exe & AllowlistManifest checks.
CapabilityBoundingSet=CAP_KILL CAP_NET_ADMIN CAP_SYS_PTRACE
AmbientCapabilities=CAP_KILL CAP_NET_ADMIN CAP_SYS_PTRACE
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
"#
        );

        vec![
            LinuxUnitSpec {
                filename: BROKER_SOCKET_UNIT,
                is_user_unit: false,
                content: socket_unit,
            },
            LinuxUnitSpec {
                filename: BROKER_SERVICE_UNIT,
                is_user_unit: false,
                content: service_unit,
            },
        ]
    }
}

/// Linux `systemd` service lifecycle manager (`install`, `uninstall`, `start`, `stop`, `status`, `render`).
#[cfg(target_os = "linux")]
pub mod manager {
    use super::linux_service::{
        BROKER_SERVICE_UNIT, BROKER_SOCKET_UNIT, DEFAULT_ACTIVE_MODELS_DIR,
        DEFAULT_ALLOWLIST_PATH, DEFAULT_BIN_INSTALL_PATH, DEFAULT_BROKER_BIN_INSTALL_PATH,
        DEFAULT_BROKER_SOCKET_PATH, DEFAULT_DRILL_TTL_SECONDS, DEFAULT_EBPF_INSTALL_OBJ,
        DEFAULT_EBPF_SRC_OBJ, DEFAULT_INSTALL_LIB_DIR, EBPF_UNIT, FANOTIFY_UNIT, OBSERVER_UNIT,
        render_broker_systemd_units, render_broker_systemd_units_with_ttl,
        render_systemd_units_with_broker_opts,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const SYSTEM_UNIT_DIR: &str = "/etc/systemd/system";
    const USER_UNIT_DIR: &str = "/etc/systemd/user";

    fn run_systemctl(args: &[&str]) -> Result<String, String> {
        let output = Command::new("systemctl")
            .args(args)
            .output()
            .map_err(|e| format!("failed to execute systemctl {}: {e}", args.join(" ")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if output.status.success() {
            Ok(stdout)
        } else {
            Err(format!(
                "systemctl {} failed: {stdout} {stderr}",
                args.join(" ")
            ))
        }
    }

    fn ensure_kavach_user() -> Result<(), String> {
        let group_ok = Command::new("getent")
            .args(["group", "kavach"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !group_ok {
            let status = Command::new("groupadd")
                .args(["--system", "kavach"])
                .status()
                .map_err(|e| format!("failed to run groupadd kavach: {e}"))?;
            if !status.success() {
                return Err(format!("groupadd kavach exited with status {status}"));
            }
        }

        let user_ok = Command::new("id")
            .arg("kavach")
            .output()
            .is_ok_and(|o| o.status.success());
        if user_ok {
            return Ok(());
        }
        let status = Command::new("useradd")
            .args([
                "--system",
                "--gid",
                "kavach",
                "--no-create-home",
                "--shell",
                "/usr/sbin/nologin",
                "kavach",
            ])
            .status()
            .map_err(|e| format!("failed to run useradd kavach: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("useradd kavach exited with status {status}"))
        }
    }

    fn copy_file_atomic_mode(src: &Path, dst: &Path, mode: u32) -> Result<(), String> {
        if !src.is_file() {
            return Err(format!("file missing at {}", src.display()));
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("mkdir {} failed: {e}", parent.display()))?;
        }
        // Staging via temp sibling + rename avoids ETXTBSY or partial reads on redeploy.
        let tmp = dst.with_extension("tmp");
        std::fs::copy(src, &tmp)
            .map_err(|e| format!("copy {} -> {} failed: {e}", src.display(), tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {} failed: {e}", tmp.display()))?;
        std::fs::rename(&tmp, dst).map_err(|e| format!("install {} failed: {e}", dst.display()))?;
        Ok(())
    }

    pub(crate) fn stage_broker_binary(src_broker: &Path, dst_broker: &Path) -> Result<(), String> {
        copy_file_atomic_mode(src_broker, dst_broker, 0o755)
    }

    pub(crate) fn validate_install_allowlist(
        allowlist_path: &Path,
        with_broker: bool,
    ) -> Result<Option<&Path>, String> {
        if !allowlist_path.is_file() {
            if with_broker {
                return Err(format!(
                    "signed allowlist missing at {} (build and sign with `kavach-pack allowlist-build` before enabling --with-broker)",
                    allowlist_path.display()
                ));
            }
            return Ok(None);
        }
        let bytes = std::fs::read(allowlist_path)
            .map_err(|e| format!("failed reading {}: {e}", allowlist_path.display()))?;
        let verifying_key = kavach_core::pinned_reference_verifying_key();
        let min_gen = kavach_core::KavachConfig::safe_defaults()
            .allowlist
            .required_policy_generation;
        let now_utc = kavach_core::current_utc_rfc3339();
        kavach_core::AllowlistManifest::parse_and_verify_with_policy(
            &bytes,
            &verifying_key,
            min_gen,
            Some(kavach_core::PINNED_REFERENCE_KEY_ID),
            &now_utc,
        )
        .map_err(|e| format!("allowlist verification failed ({}): {e}", allowlist_path.display()))?;
        Ok(Some(allowlist_path))
    }

    pub(crate) fn stage_install_artifacts(
        src_bin: &Path,
        src_ebpf_obj: &Path,
        src_models_dir: &Path,
        src_allowlist: Option<&Path>,
        dst_bin: &Path,
        dst_lib_dir: &Path,
    ) -> Result<(), String> {
        if !src_bin.is_file() {
            return Err(format!("binary missing at {}", src_bin.display()));
        }
        if !src_ebpf_obj.is_file() {
            return Err(format!(
                "eBPF object missing at {} (build with `cargo xtask build-ebpf`)",
                src_ebpf_obj.display()
            ));
        }
        if !src_models_dir.join("manifest.json").is_file()
            || !src_models_dir.join("manifest.sig").is_file()
        {
            return Err(format!(
                "signed bundle missing manifest.json/manifest.sig under {}",
                src_models_dir.display()
            ));
        }
        if let Some(allow_src) = src_allowlist
            && !allow_src.is_file()
        {
            return Err(format!("allowlist missing at {}", allow_src.display()));
        }

        let dst_models_parent = dst_lib_dir.join("models");
        let dst_models_dir = dst_models_parent.join("active");
        std::fs::create_dir_all(&dst_models_dir)
            .map_err(|e| format!("mkdir {} failed: {e}", dst_models_dir.display()))?;
        for dir in [
            dst_lib_dir,
            dst_models_parent.as_path(),
            dst_models_dir.as_path(),
        ] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {} failed: {e}", dir.display()))?;
        }

        copy_file_atomic_mode(src_bin, dst_bin, 0o755)?;

        let dst_ebpf = dst_lib_dir.join("kavach_probes.bpf.o");
        copy_file_atomic_mode(src_ebpf_obj, &dst_ebpf, 0o644)?;

        for entry in std::fs::read_dir(src_models_dir)
            .map_err(|e| format!("readdir {} failed: {e}", src_models_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("readdir entry failed: {e}"))?;
            let path = entry.path();
            if path.is_file() {
                let target = dst_models_dir.join(entry.file_name());
                copy_file_atomic_mode(&path, &target, 0o644)?;
            }
        }

        if let Some(allow_src) = src_allowlist {
            let dst_policy_dir = dst_lib_dir.join("policy");
            std::fs::create_dir_all(&dst_policy_dir)
                .map_err(|e| format!("mkdir {} failed: {e}", dst_policy_dir.display()))?;
            std::fs::set_permissions(&dst_policy_dir, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {} failed: {e}", dst_policy_dir.display()))?;
            let dst_allowlist = dst_policy_dir.join("allowlist.json");
            copy_file_atomic_mode(allow_src, &dst_allowlist, 0o644)?;
        }
        Ok(())
    }

    pub fn render_units_to_dir(
        out_dir: Option<&Path>,
        bin_path: Option<&str>,
        ebpf_obj_path: Option<&str>,
        with_broker: bool,
    ) -> Result<String, String> {
        let exe = match bin_path {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?,
        };
        let obj = PathBuf::from(ebpf_obj_path.unwrap_or(DEFAULT_EBPF_INSTALL_OBJ));
        let mut units = render_systemd_units_with_broker_opts(
            &exe,
            &obj,
            with_broker.then_some(DEFAULT_BROKER_SOCKET_PATH),
            DEFAULT_DRILL_TTL_SECONDS,
        );
        if with_broker {
            let broker_bin = exe
                .parent()
                .map(|dir| dir.join("kavach-broker"))
                .unwrap_or_else(|| PathBuf::from(DEFAULT_BROKER_BIN_INSTALL_PATH));
            units.extend(render_broker_systemd_units(&broker_bin));
        }

        if let Some(dir) = out_dir {
            std::fs::create_dir_all(dir)
                .map_err(|e| format!("mkdir {} failed: {e}", dir.display()))?;
            let mut written = Vec::new();
            for unit in units {
                let target = dir.join(unit.filename);
                std::fs::write(&target, &unit.content)
                    .map_err(|e| format!("write {} failed: {e}", target.display()))?;
                written.push(target.display().to_string());
            }
            Ok(format!(
                "Rendered systemd units:\n  {}",
                written.join("\n  ")
            ))
        } else {
            let mut out = String::new();
            for unit in units {
                out.push_str(&format!(
                    "# === {} ({}) ===\n{}\n",
                    unit.filename,
                    if unit.is_user_unit { "user" } else { "system" },
                    unit.content
                ));
            }
            Ok(out)
        }
    }

    pub fn install_service(binary_path: Option<&str>) -> Result<String, String> {
        install_service_with_options(
            binary_path,
            None,
            false,
            DEFAULT_DRILL_TTL_SECONDS,
            DEFAULT_DRILL_TTL_SECONDS,
        )
    }

    pub fn install_service_with_options(
        binary_path: Option<&str>,
        broker_binary_path: Option<&str>,
        with_broker: bool,
        suspend_ttl_secs: u32,
        quarantine_ttl_secs: u32,
    ) -> Result<String, String> {
        ensure_kavach_user()?;
        let src_exe = match binary_path {
            Some(p) => PathBuf::from(p),
            None => std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?,
        };
        let src_broker = broker_binary_path.map(PathBuf::from).unwrap_or_else(|| {
            src_exe
                .parent()
                .map(|dir| dir.join("kavach-broker"))
                .unwrap_or_else(|| PathBuf::from("kavach-broker"))
        });
        if with_broker && !src_broker.is_file() {
            return Err(format!(
                "kavach-broker binary missing at {} (build with `cargo build --release -p kavach-broker --features active-containment`)",
                src_broker.display()
            ));
        }

        let allowlist_path = Path::new(DEFAULT_ALLOWLIST_PATH);
        let validated_allowlist = validate_install_allowlist(allowlist_path, with_broker)?;

        let dst_bin = Path::new(DEFAULT_BIN_INSTALL_PATH);
        let dst_broker_bin = Path::new(DEFAULT_BROKER_BIN_INSTALL_PATH);
        let dst_lib_dir = Path::new(DEFAULT_INSTALL_LIB_DIR);
        stage_install_artifacts(
            &src_exe,
            Path::new(DEFAULT_EBPF_SRC_OBJ),
            Path::new(DEFAULT_ACTIVE_MODELS_DIR),
            validated_allowlist,
            dst_bin,
            dst_lib_dir,
        )?;
        if with_broker {
            stage_broker_binary(&src_broker, dst_broker_bin)?;
        }

        let mut units = render_systemd_units_with_broker_opts(
            dst_bin,
            Path::new(DEFAULT_EBPF_INSTALL_OBJ),
            with_broker.then_some(DEFAULT_BROKER_SOCKET_PATH),
            quarantine_ttl_secs,
        );
        if with_broker {
            units.extend(render_broker_systemd_units_with_ttl(
                dst_broker_bin,
                suspend_ttl_secs,
            ));
        } else {
            let _ = run_systemctl(&["stop", BROKER_SERVICE_UNIT, BROKER_SOCKET_UNIT]);
            let _ = run_systemctl(&["disable", BROKER_SERVICE_UNIT, BROKER_SOCKET_UNIT]);
            for stale in [
                Path::new(SYSTEM_UNIT_DIR).join(BROKER_SERVICE_UNIT),
                Path::new(SYSTEM_UNIT_DIR).join(BROKER_SOCKET_UNIT),
                dst_broker_bin.to_path_buf(),
            ] {
                if stale.exists() {
                    let _ = std::fs::remove_file(stale);
                }
            }
        }
        for unit in units {
            let dir = if unit.is_user_unit {
                USER_UNIT_DIR
            } else {
                SYSTEM_UNIT_DIR
            };
            std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {dir} failed: {e}"))?;
            let target = Path::new(dir).join(unit.filename);
            std::fs::write(&target, &unit.content)
                .map_err(|e| format!("write {} failed: {e}", target.display()))?;
        }
        run_systemctl(&["daemon-reload"])?;
        if with_broker {
            // Never auto-enable active-containment units on boot: Phase 4 drills are manual-start only
            // so a reboot cannot re-arm SIGSTOP/nftables unattended.
            let _ = run_systemctl(&[
                "disable",
                BROKER_SERVICE_UNIT,
                BROKER_SOCKET_UNIT,
                EBPF_UNIT,
                FANOTIFY_UNIT,
                OBSERVER_UNIT,
            ]);
            Ok(format!(
                "Staged {bin}, {broker}, {lib}/kavach_probes.bpf.o, {lib}/models/active/ (manual start only, not boot-enabled; suspend_ttl={suspend_ttl_secs}s, quarantine_ttl={quarantine_ttl_secs}s).",
                bin = dst_bin.display(),
                broker = dst_broker_bin.display(),
                lib = dst_lib_dir.display(),
            ))
        } else {
            run_systemctl(&["enable", OBSERVER_UNIT, FANOTIFY_UNIT, EBPF_UNIT])?;
            let allow_note = if validated_allowlist.is_some() {
                format!(", {}/policy/allowlist.json", dst_lib_dir.display())
            } else {
                String::new()
            };
            Ok(format!(
                "Staged {bin}, {lib}/kavach_probes.bpf.o, {lib}/models/active/{allow_note} and enabled ({OBSERVER_UNIT}, {FANOTIFY_UNIT}, {EBPF_UNIT}).",
                bin = dst_bin.display(),
                lib = dst_lib_dir.display()
            ))
        }
    }

    pub fn uninstall_service() -> Result<String, String> {
        let _ = stop_service();
        let _ = run_systemctl(&[
            "disable",
            BROKER_SERVICE_UNIT,
            BROKER_SOCKET_UNIT,
            EBPF_UNIT,
            FANOTIFY_UNIT,
            OBSERVER_UNIT,
        ]);
        for path in [
            Path::new(SYSTEM_UNIT_DIR).join(BROKER_SERVICE_UNIT),
            Path::new(SYSTEM_UNIT_DIR).join(BROKER_SOCKET_UNIT),
            Path::new(DEFAULT_BROKER_BIN_INSTALL_PATH).to_path_buf(),
            Path::new(SYSTEM_UNIT_DIR).join(OBSERVER_UNIT),
            Path::new(SYSTEM_UNIT_DIR).join(FANOTIFY_UNIT),
            Path::new(SYSTEM_UNIT_DIR).join(EBPF_UNIT),
            Path::new(USER_UNIT_DIR).join(super::linux_service::NOTIFY_USER_UNIT),
        ] {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("remove {} failed: {e}", path.display()))?;
            }
        }
        run_systemctl(&["daemon-reload"])?;
        Ok("Uninstalled split Kavach-NPU systemd units.".to_string())
    }

    fn broker_unit_installed() -> bool {
        Path::new(SYSTEM_UNIT_DIR)
            .join(BROKER_SERVICE_UNIT)
            .is_file()
    }

    pub fn start_service() -> Result<String, String> {
        if broker_unit_installed() {
            run_systemctl(&[
                "start",
                BROKER_SOCKET_UNIT,
                BROKER_SERVICE_UNIT,
                OBSERVER_UNIT,
                FANOTIFY_UNIT,
                EBPF_UNIT,
            ])?;
            return Ok("Started Kavach-NPU broker, observer, and isolated collectors.".to_string());
        }
        run_systemctl(&["start", OBSERVER_UNIT, FANOTIFY_UNIT, EBPF_UNIT])?;
        Ok("Started Kavach-NPU observer and isolated collectors.".to_string())
    }

    pub fn stop_service() -> Result<String, String> {
        if broker_unit_installed() {
            run_systemctl(&[
                "stop",
                EBPF_UNIT,
                FANOTIFY_UNIT,
                OBSERVER_UNIT,
                BROKER_SERVICE_UNIT,
                BROKER_SOCKET_UNIT,
            ])?;
            return Ok("Stopped Kavach-NPU broker, observer, and isolated collectors.".to_string());
        }
        run_systemctl(&["stop", EBPF_UNIT, FANOTIFY_UNIT, OBSERVER_UNIT])?;
        Ok("Stopped Kavach-NPU observer and isolated collectors.".to_string())
    }

    pub fn query_status() -> Result<String, String> {
        let mut units = vec![OBSERVER_UNIT, FANOTIFY_UNIT, EBPF_UNIT];
        if broker_unit_installed() {
            units.push(BROKER_SOCKET_UNIT);
            units.push(BROKER_SERVICE_UNIT);
        }
        let mut args = vec!["status", "--no-pager"];
        args.extend(units);
        let output = Command::new("systemctl")
            .args(&args)
            .output()
            .map_err(|e| format!("failed to execute systemctl status: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !stdout.is_empty() {
            Ok(stdout)
        } else if !stderr.is_empty() {
            Ok(stderr)
        } else {
            Ok("systemd units not installed.".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_constants_validity() {
        assert_eq!(SERVICE_NAME, "KavachNpuSentinel");
        assert!(SERVICE_DISPLAY_NAME.contains("Kavach-NPU"));
        assert!(SERVICE_DESCRIPTION.contains("AMD XDNA NPU"));
        assert!(SERVICE_DESCRIPTION.contains("ransomware"));
    }

    #[test]
    fn test_service_running_flag_atomic_flip() {
        SERVICE_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(SERVICE_RUNNING.load(std::sync::atomic::Ordering::SeqCst));
        SERVICE_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(!SERVICE_RUNNING.load(std::sync::atomic::Ordering::SeqCst));
        SERVICE_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(windows)]
    #[test]
    fn test_utf16_conversion() {
        let wide = win_service::to_wide_null("TestService");
        assert_eq!(wide.last(), Some(&0));
        assert_eq!(wide.len(), 12);

        // Unicode with Hindi character test
        let wide_unicode = win_service::to_wide_null("कवच");
        assert_eq!(wide_unicode.last(), Some(&0));
        assert!(wide_unicode.len() >= 4);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_linux_split_systemd_units_least_privilege() {
        let units = linux_service::render_systemd_units(
            std::path::Path::new("/usr/local/bin/kavach-npu"),
            std::path::Path::new("/usr/local/lib/kavach/kavach_probes.bpf.o"),
        );
        assert_eq!(units.len(), 4);

        let observer = &units[0];
        assert_eq!(observer.filename, linux_service::OBSERVER_UNIT);
        assert!(!observer.is_user_unit);
        assert!(observer.content.contains("User=kavach"));
        assert!(observer.content.contains("Group=kavach"));
        assert!(
            observer
                .content
                .contains("WorkingDirectory=/usr/local/lib/kavach")
        );
        assert!(observer.content.contains("ProtectHome=yes"));
        assert!(observer.content.contains("RuntimeDirectory=kavach"));
        assert!(observer.content.contains("StateDirectory=kavach"));
        assert!(observer.content.contains("CapabilityBoundingSet=\n"));
        assert!(observer.content.contains("MemoryMax=75M"));
        assert!(!observer.content.contains("LimitMEMLOCK=infinity"));
        assert!(!observer.content.contains("CAP_SYS_ADMIN"));
        assert!(!observer.content.contains("--broker-socket"));

        let broker_observer_units = linux_service::render_systemd_units_with_broker_opts(
            std::path::Path::new("/usr/local/bin/kavach-npu"),
            std::path::Path::new("/usr/local/lib/kavach/kavach_probes.bpf.o"),
            Some("/run/kavach/broker.sock"),
            30,
        );
        assert!(
            broker_observer_units[0]
                .content
                .contains("--broker-socket /run/kavach/broker.sock")
        );
        assert!(
            broker_observer_units[0]
                .content
                .contains("--quarantine-ttl-secs 30")
        );

        let fanotify = &units[1];
        assert_eq!(fanotify.filename, linux_service::FANOTIFY_UNIT);
        assert!(fanotify.content.contains("CAP_SYS_ADMIN"));
        assert!(fanotify.content.contains("ReadWritePaths=/run/kavach"));
        assert!(!fanotify.content.contains("LimitMEMLOCK=infinity"));
        assert!(!fanotify.content.contains("CAP_KILL"));
        assert!(!fanotify.content.contains("CAP_NET_ADMIN"));

        let ebpf = &units[2];
        assert_eq!(ebpf.filename, linux_service::EBPF_UNIT);
        assert!(ebpf.content.contains("CAP_BPF CAP_PERFMON"));
        assert!(ebpf.content.contains("LimitMEMLOCK=infinity"));
        assert!(!ebpf.content.contains("CAP_SYS_ADMIN"));
        assert!(!ebpf.content.contains("CAP_KILL"));
        assert!(!ebpf.content.contains("CAP_NET_ADMIN"));

        let notify = &units[3];
        assert_eq!(notify.filename, linux_service::NOTIFY_USER_UNIT);
        assert!(notify.is_user_unit);
        assert!(notify.content.contains("notify-agent"));

        let broker_units = linux_service::render_broker_systemd_units(std::path::Path::new(
            "/usr/local/bin/kavach-broker",
        ));
        assert_eq!(broker_units.len(), 2);
        assert_eq!(broker_units[0].filename, linux_service::BROKER_SOCKET_UNIT);
        assert!(
            broker_units[0]
                .content
                .contains("ListenStream=/run/kavach/broker.sock")
        );
        assert_eq!(broker_units[1].filename, linux_service::BROKER_SERVICE_UNIT);
        assert!(
            broker_units[1]
                .content
                .contains("WorkingDirectory=/usr/local/lib/kavach")
        );
        assert!(broker_units[1].content.contains("--allow-user kavach"));
        assert!(broker_units[1].content.contains("--suspend-ttl-secs 30"));
        assert!(
            broker_units[1]
                .content
                .contains("CAP_KILL CAP_NET_ADMIN CAP_SYS_PTRACE")
        );
        assert!(
            broker_units[1]
                .content
                .contains("nft delete table inet kavach")
        );
        assert!(!broker_units[1].content.contains("CAP_SYS_ADMIN"));
        assert!(!broker_units[1].content.contains("CAP_BPF"));
        assert!(!broker_units[1].content.contains("LimitMEMLOCK=infinity"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_stage_install_artifacts_to_temp_rootfs() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("kavach_stage_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        let fake_bin = tmp.join("src_bin");
        let fake_ebpf = tmp.join("src_probes.bpf.o");
        let fake_allowlist = tmp.join("allowlist.json");
        std::fs::write(&fake_bin, b"elf-bin").expect("write bin");
        std::fs::write(&fake_ebpf, b"ebpf-elf").expect("write ebpf");
        std::fs::write(&fake_allowlist, b"{}").expect("write allowlist");

        let dst_bin = tmp.join("usr/local/bin/kavach-npu");
        let dst_lib = tmp.join("usr/local/lib/kavach");
        manager::stage_install_artifacts(
            &fake_bin,
            &fake_ebpf,
            std::path::Path::new("models/active"),
            Some(&fake_allowlist),
            &dst_bin,
            &dst_lib,
        )
        .expect("stage install artifacts");

        assert!(dst_bin.is_file());
        assert_eq!(
            std::fs::metadata(&dst_bin).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(dst_lib.join("kavach_probes.bpf.o").is_file());
        assert!(dst_lib.join("models/active/manifest.json").is_file());
        assert!(dst_lib.join("models/active/manifest.sig").is_file());
        assert!(
            dst_lib
                .join("models/active/kavach_stage2_int8.json")
                .is_file()
        );
        assert!(dst_lib.join("policy/allowlist.json").is_file());
        assert_eq!(
            std::fs::metadata(dst_lib.join("policy/allowlist.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        let missing_err =
            manager::validate_install_allowlist(&tmp.join("missing_allowlist.json"), true)
                .unwrap_err();
        assert!(missing_err.contains("signed allowlist missing"));
        assert!(
            manager::validate_install_allowlist(&tmp.join("missing_allowlist.json"), false)
                .unwrap()
                .is_none()
        );
        let invalid_err = manager::validate_install_allowlist(&fake_allowlist, true).unwrap_err();
        assert!(invalid_err.contains("allowlist verification failed"));

        let fake_broker = tmp.join("src_broker");
        std::fs::write(&fake_broker, b"broker-elf").expect("write broker");
        let dst_broker = tmp.join("usr/local/bin/kavach-broker");
        manager::stage_broker_binary(&fake_broker, &dst_broker).expect("stage broker binary");
        assert!(dst_broker.is_file());
        assert_eq!(
            std::fs::metadata(&dst_broker).unwrap().permissions().mode() & 0o777,
            0o755
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
