//! Ephemeral SSH CA & OpenSSH v01 certificate issuance, unified SSH/SFTP
//! communicator (`neotales-ssh`), ordered `vjs`/`vaelhearth` SFTP execution,
//! multi-reboot tracking, and mandatory guest sealing.

pub mod certs;
pub mod client;
pub mod error;
pub mod guest_runtime;
pub mod reboot;
pub mod seal;

pub use certs::{
    EphemeralBuildIdentity, EphemeralEd25519Key, IssuedSshCertificate, generate_ephemeral_x509,
    issue_ed25519_cert,
};
pub use client::{
    ExecOutput, SshCommunicator, SshTarget, build_command_with_env, connect_blocking,
};
pub use error::{Result, SshError};
pub use guest_runtime::{
    GuestRuntimeManager, UNIX_RT_STAGING_DIR, WINDOWS_RT_STAGING_DIR, build_vaelhearth_argv,
    build_vaelhearth_command, build_vjs_command, format_remote_command, resolve_local_tool_binary,
};
pub use reboot::{read_boot_id, reboot_and_wait};
pub use seal::{
    UNIX_SCRIPTS_STAGING_DIR, WINDOWS_SCRIPTS_STAGING_DIR, build_exec_command,
    build_script_file_command, build_shell_command, build_unix_seal_script,
    build_unix_seal_script_with_runtimes, build_windows_seal_script,
    build_windows_seal_script_with_runtimes, execute_step_over_ssh, run_mandatory_seal,
    staged_script_path,
};
