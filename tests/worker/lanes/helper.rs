//! Self-written synthetic framing peer. No compiler, proof or app execution.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};
use std::thread;
use std::time::Duration;

const BASE: &str = "/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/sandbox/processwrapper-sandbox";
fn send(bytes: &[u8], split: bool) {
    let mut out = io::stdout().lock();
    for piece in bytes.chunks(if split { 9 } else { 36 }) {
        out.write_all(piece).unwrap();
        out.flush().unwrap();
        if split {
            thread::sleep(Duration::from_millis(2))
        }
    }
}
fn run(mode: &str) -> u8 {
    let idle = std::env::current_dir().unwrap();
    let split = mode == "split";
    let mut input = io::stdin().lock();
    let mut leaked = None;
    if mode == "startup_fd" {
        leaked = Some(std::fs::File::open("/dev/null").unwrap());
    }
    for n in 1u8..=8 {
        if let Some(ref file) = leaked {
            std::hint::black_box(file);
        }
        let mut command = [0u8];
        input.read_exact(&mut command).unwrap();
        if command == [0] {
            if mode == "late" {
                eprint!("unexpected tail")
            }
            if mode == "lateout" {
                send(b"x", false)
            }
            return if mode == "retire_status" { 1 } else { 0 };
        }
        assert_eq!(command[0], n);
        assert!(n <= 7);
        let mut sandbox = [0u8; 4];
        input.read_exact(&mut sandbox).unwrap();
        let sandbox = u32::from_be_bytes(sandbox);
        assert_ne!(sandbox, 0);
        let mut response = [0u8; 36];
        response[0..4].copy_from_slice(&[b'P', b'A', 2, n]);
        input.read_exact(&mut response[4..]).unwrap();
        assert_eq!(std::env::current_dir().unwrap(), idle);
        if mode != "badcwd" {
            std::env::set_current_dir(format!("{BASE}/{sandbox}/execroot/_main")).unwrap();
        }
        match mode {
            "entry_nonce" => response[32] ^= 1,
            "entry_version" => response[2] = 3,
            "entry_ticket" => response[3] += 1,
            "entry_error" => eprint!("premature"),
            "entry_truncated" => {
                send(&response[..20], false);
                return 1;
            }
            "entry_fd" => leaked = Some(std::fs::File::open("/dev/null").unwrap()),
            _ => (),
        }
        send(&response, split);
        let mut go = [0u8; 36];
        input.read_exact(&mut go).unwrap();
        response[1] = b'G';
        assert_eq!(go, response);
        if mode == "hang" {
            thread::sleep(Duration::from_secs(30));
            return 1;
        }
        if mode != "no_return" {
            std::env::set_current_dir(&idle).unwrap();
        }
        response[1] = b'V';
        let _unexpected = if mode == "residual_child" {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .arg("temporary")
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            Some(command.spawn().unwrap())
        } else {
            None
        };
        match mode {
            "failure" | "failure_exit" | "failure_empty" => {
                response[1] = b'F';
                if mode != "failure_empty" {
                    eprint!("pre");
                }
                send(&response, split);
                if mode != "failure_empty" {
                    io::stderr().write_all(b"\x00tail\xff\n").unwrap();
                }
                return if mode == "failure_exit" { 0 } else { 1 };
            }
            "wrong_nonce" => response[22] ^= 1,
            "wrong_code" => response[1] = b'G',
            "partial" => {
                send(&response[..15], false);
                return 1;
            }
            "extra" => {
                send(&[&response[..], b"xyz"].concat(), false);
                return 1;
            }
            "oversize" => io::stderr().write_all(&vec![0x34; 512 * 1024 + 1]).unwrap(),
            "limit" => io::stderr().write_all(&vec![0x34; 512 * 1024]).unwrap(),
            "leak" => leaked = Some(std::fs::File::open("/dev/null").unwrap()),
            "idle_file" => std::fs::write(idle.join("unexpected"), b"x").unwrap(),
            "goodwarn" => eprint!("real warning\n"),
            "wrong_thread" => {
                thread::spawn(|| thread::sleep(Duration::from_secs(30)));
            }
            _ => (),
        }
        send(&response, split);
    }
    1
}
fn main() -> std::process::ExitCode {
    let words = std::env::args().collect::<Vec<_>>();
    if words[1] == "temporary" {
        return std::process::ExitCode::SUCCESS;
    }
    assert_eq!(words[1], "--proven-session-v2");
    let mode = &words[words.iter().position(|v| v == "--crate-name").unwrap() + 1];
    let choice = mode.clone();
    std::process::ExitCode::from(thread::spawn(move || run(&choice)).join().unwrap())
}
