// SPDX-License-Identifier: GPL-3.0-only
//! What the program gives up before it connects to anything. What comes from
//! a host PC is parsed here, and that PC may be a stranger's, so the program
//! cannot gain privileges, write a core file or a file of any size, and
//! dies with whoever started it. Linux only; elsewhere nothing is done.

#[cfg(target_os = "linux")]
pub fn apply() {
    use rustix::process::{Resource, Rlimit, Signal, set_parent_process_death_signal, setrlimit};
    use rustix::thread::set_no_new_privs;
    // None of these can fail in a way worth stopping for.
    let _ = set_parent_process_death_signal(Some(Signal::KILL));
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    let _ = setrlimit(Resource::Core, none);
    let _ = setrlimit(Resource::Fsize, none);
    let _ = set_no_new_privs(true);
    forbid_files();
}

#[cfg(target_os = "linux")]
/// With Landlock in the kernel, the program may not open, create or remove a
/// file or folder at all: it needs its pipes and the network only. Where the
/// kernel has no Landlock, or only part of it, it does what it can.
fn forbid_files() {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr};
    let abi = ABI::V1;
    let _ = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self());
}

#[cfg(not(target_os = "linux"))]
pub fn apply() {}
