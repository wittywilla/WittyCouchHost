// SPDX-License-Identifier: GPL-3.0-only
use rustix::process::{Resource, Rlimit, Signal, set_parent_process_death_signal, setrlimit};
use rustix::thread::set_no_new_privs;

pub fn apply() {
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

/// With Landlock in the kernel, the program may not open, create or remove a file or folder at
/// all: it needs its pipes and the network only. Where the kernel has no Landlock, or only part
/// of it, it does what it can.
fn forbid_files() {
    use landlock::{ABI, Access, AccessFs, Ruleset, RulesetAttr};
    let abi = ABI::V1;
    let _ = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .and_then(|r| r.create())
        .and_then(|r| r.restrict_self());
}
