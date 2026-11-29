//! CatCloud lightweight Windows TUN helper service library.
//!
//! Cross-platform modules (`protocol`, `yaml_guard`, `proxy`, `pe_check`) compile and pass full
//! unit tests on Windows, Linux, and macOS. Windows-specific ACL, SCM, Named Pipe, installer,
//! and Job Object runtime modules are gated under `#[cfg(windows)]`.

pub mod pe_check;
pub mod protocol;
pub mod proxy;
pub mod yaml_guard;

#[cfg(windows)]
pub mod install;
#[cfg(windows)]
pub mod runtime;
#[cfg(windows)]
pub mod win_acl;
#[cfg(windows)]
pub mod win_pipe;
#[cfg(windows)]
pub mod win_scm;
