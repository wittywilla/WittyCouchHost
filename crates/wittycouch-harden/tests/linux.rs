// SPDX-License-Identifier: GPL-3.0-only
//! CHO-016, run on Linux: a copy of this test program hardens itself, then says what it can still do.
#![cfg(target_os = "linux")]

use std::io::Read;
use std::process::Command;

const CHILD: &str = "HARDEN_CHILD";

fn field(text: &str, name: &str) -> String {
    text.lines()
        .find_map(|l| l.strip_prefix(name))
        .unwrap_or("")
        .trim()
        .to_owned()
}

/// What a hardened process reports. No new privileges is a thread's own (a thread started later has it
/// too), so the thread that hardens is the one asked.
/// The files it reads are opened before it gives anything up
/// (it will not be allowed to open another).
#[test]
fn hardened_child() {
    if std::env::var_os(CHILD).is_none() {
        return;
    }
    let mut status = std::fs::File::open("/proc/thread-self/status").unwrap();
    let mut limits = std::fs::File::open("/proc/self/limits").unwrap();
    wittycouch_harden::apply();
    let (mut s, mut l) = (String::new(), String::new());
    status.read_to_string(&mut s).unwrap();
    limits.read_to_string(&mut l).unwrap();
    println!("HARDEN no_new_privs={}", field(&s, "NoNewPrivs:"));
    println!(
        "HARDEN core={}",
        field(&l, "Max core file size")
            .split_whitespace()
            .next()
            .unwrap_or("")
    );
    println!(
        "HARDEN fsize={}",
        field(&l, "Max file size")
            .split_whitespace()
            .next()
            .unwrap_or("")
    );
    println!(
        "HARDEN pdeathsig={:?}",
        rustix::process::parent_process_death_signal().unwrap()
    );
    let open = std::fs::File::open("/etc/hostname")
        .or_else(|_| std::fs::File::open("/proc/self/cmdline"))
        .map(|_| "allowed")
        .unwrap_or("denied");
    println!("HARDEN open={open}");
}

#[test]
fn the_program_gives_up_what_it_says_it_does() {
    if std::env::var_os(CHILD).is_some() {
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "hardened_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout).replace("HARDEN ", "\n");
    let get = |k: &str| field(&text, &format!("{k}="));
    assert_eq!(get("no_new_privs"), "1", "{text}");
    assert_eq!(get("core"), "0", "no core file");
    assert_eq!(get("fsize"), "0", "no file of any size");
    assert!(
        get("pdeathsig").contains("KILL") || get("pdeathsig").contains('9'),
        "dies with its parent: {text}"
    );
    // With Landlock in the kernel, no file can be opened any more.
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if lsm.split(',').any(|m| m.trim() == "landlock") {
        assert_eq!(get("open"), "denied", "{text}");
    } else {
        eprintln!("this kernel has no Landlock ({lsm:?}): file access was not checked");
    }
}
