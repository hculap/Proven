//! Two independent reads, from the caller and the peer. Neither RPC traffic
//! nor Bazel's private authentication files form part of this observation.
use super::*;
use crate::integrity::resident::peer_namespace;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Live {
    pub server: Identity,
    pub listener: Listener,
}

fn positive(raw: &str) -> io::Result<u64> {
    raw.parse::<u64>()
        .ok()
        .filter(|n| *n > 0 && n.to_string() == raw)
        .ok_or_else(|| bad("invalid socket number"))
}

pub(super) fn tcp(raw: &str, v6: bool, uid: u32) -> io::Result<Vec<Listener>> {
    let mut lines = raw.lines();
    require(
        lines
            .next()
            .is_some_and(|s| s.contains("local_address") && s.contains("inode")),
        "invalid TCP table",
    )?;
    let (family, ip, text) = if v6 {
        ("tcp6", "00000000000000000000000001000000", "[::1]")
    } else {
        ("tcp", "0100007F", "127.0.0.1")
    };
    let hex = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    };
    let mut result = Vec::new();
    for row in lines {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        require(
            fields.len() >= 10 && fields[3].len() == 2 && hex(fields[3]),
            "invalid TCP state",
        )?;
        if fields[3] != "0A" {
            continue;
        }
        let (host, port) = fields[1]
            .split_once(':')
            .ok_or_else(|| bad("invalid TCP address"))?;
        require(
            host == ip && fields[7] == uid.to_string() && port.len() == 4 && hex(port),
            "unexpected listener address or owner",
        )?;
        let port = u16::from_str_radix(port, 16).map_err(|_| bad("invalid TCP port"))?;
        require(port > 0, "zero port")?;
        result.push(Listener {
            family: family.into(),
            address: format!("{text}:{port}"),
            inode: positive(fields[9])?,
        });
    }
    Ok(result)
}

fn listeners(peer: &Identity) -> io::Result<Vec<Listener>> {
    let path = Path::new("/proc").join(peer.pid.to_string()).join("net");
    let read = |name: &str| fs::read_to_string(path.join(name));
    let devices = read("dev")?;
    require(
        devices
            .lines()
            .skip(2)
            .map(|row| row.split(':').next().unwrap_or_default().trim())
            .eq(["lo"]),
        "unexpected network interface",
    )?;
    for name in ["udp", "udp6"] {
        let data = read(name)?;
        require(
            data.lines().count() == 1 && data.contains("local_address"),
            "UDP endpoint in broker namespace",
        )?;
    }
    let mut tcp4 = tcp(&read("tcp")?, false, peer.uid)?;
    tcp4.extend(tcp(&read("tcp6")?, true, peer.uid)?);
    Ok(tcp4)
}

/// read_dir and readlink are separate system calls. A disappearing slot
/// invalidates that entire observation. Never combine partial inventories.
pub(super) fn complete_census(
    same_task: impl Fn() -> io::Result<()>,
    mut scan: impl FnMut() -> io::Result<Option<bool>>,
) -> io::Result<bool> {
    for _ in 0..8 {
        same_task()?;
        let result = scan()?;
        same_task()?;
        if let Some(found) = result {
            return Ok(found);
        }
        std::thread::yield_now();
    }
    Err(bad("unstable socket owner descriptor inventory"))
}

fn owns(pid: u32, inode: u64) -> io::Result<bool> {
    let socket = PathBuf::from(format!("socket:[{inode}]"));
    let task = PathBuf::from(format!("/proc/{pid}"));
    let held = std::fs::File::open(&task)?;
    complete_census(
        || identity::still(&held, &task),
        || {
            let mut found = false;
            for entry in fs::read_dir(task.join("fd"))? {
                match fs::read_link(entry?.path()) {
                    Ok(value) => found |= value == socket,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(error),
                }
            }
            Ok(Some(found))
        },
    )
}

pub(super) fn control(peer: &Identity) -> io::Result<()> {
    let raw = fs::read_to_string(format!("/proc/{}/net/unix", peer.pid))?;
    let inode = unix(&raw)?;
    require(owns(peer.pid, inode)?, "wrong local listener holder")
}

pub(super) fn unix(raw: &str) -> io::Result<u64> {
    let mut found = None;
    let mut rows = raw.lines();
    require(
        rows.next()
            .is_some_and(|h| h.contains("Inode") && h.contains("Path")),
        "invalid Unix table",
    )?;
    for line in rows {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        require(fields.len() >= 7, "invalid Unix socket row")?;
        if fields[3] == "00010000" {
            require(
                fields.len() == 8
                    && fields[4] == "0001"
                    && fields[5] == "01"
                    && fields[7] == CONTROL
                    && found.is_none(),
                "unexpected Unix listener in broker namespace",
            )?;
            found = Some(positive(fields[6])?);
        }
    }
    found.ok_or_else(|| bad("missing Unix control listener"))
}

fn metadata(ctx: &Context) -> io::Result<Option<(u32, String)>> {
    let dir = Path::new(HOME).join(".cache/bazel");
    if matches!(dir.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound) {
        return Ok(None);
    }
    tools::direct(&dir)?;
    let mut endpoint = None;
    let read = |path: PathBuf| -> io::Result<String> {
        let meta = ctx.regular(&path)?;
        require(
            (1..=96).contains(&meta.len()),
            "invalid public server metadata length",
        )?;
        let raw = fs::read_to_string(&path)?;
        require(
            raw.is_ascii() && raw.len() as u64 == meta.len(),
            "invalid public server metadata",
        )?;
        Ok(raw.strip_suffix('\n').unwrap_or(&raw).to_owned())
    };
    for root in fs::read_dir(dir)? {
        let root = root?.path();
        tools::direct(&root)?;
        for child in fs::read_dir(root)? {
            let child = child?.path();
            if !child.symlink_metadata()?.is_dir() {
                continue;
            }
            let server = child.join("server");
            if matches!(server.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound) {
                continue;
            }
            tools::direct(&server)?;
            let address = read(server.join("command_port"))?;
            let pid = positive(&read(server.join("server.pid.txt"))?)?;
            let pid = u32::try_from(pid).map_err(|_| bad("invalid server PID"))?;
            require(pid > 1 && endpoint.is_none(), "unexpected server metadata")?;
            endpoint = Some((pid, address));
        }
    }
    Ok(endpoint)
}

fn roster(
    ctx: &Context,
    peer: &Identity,
    expected: Option<(u32, &Listener)>,
    idle: &Roster,
) -> io::Result<()> {
    let mut allowed = BTreeSet::from([peer.pid]);
    if let Some((pid, _)) = expected {
        require(allowed.insert(pid), "peer equals JVM")?;
    }
    let mut pipes = BTreeSet::new();
    for (role, row) in idle {
        let pin = ctx
            .program
            .as_ref()
            .ok_or_else(|| bad("unexpected worker"))?
            .worker();
        require(
            expected.is_some()
                && allowed.insert(row.identity.pid)
                && row.identity.pipes.into_iter().all(|i| pipes.insert(i)),
            "unexpected worker roster",
        )?;
        lanes::witness(peer.pid, (peer.uid, peer.gid), &ctx.name, role, row, pin)?;
    }
    let mut build = BTreeSet::new();
    let mut holders = Vec::new();
    for task in fs::read_dir("/proc")? {
        let Ok(pid) = task?.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let network = peer_namespace(pid, "net")?;
        if network == peer.network {
            build.insert(pid);
        } else {
            require(network == ctx.owner.network, "third network namespace")?;
        }
        if let Some((_, listener)) = expected
            && owns(pid, listener.inode)?
        {
            holders.push(pid);
        }
    }
    require(
        match expected {
            Some((pid, _)) => build == allowed && holders == [pid],
            None => build == allowed && holders.is_empty(),
        },
        "unexpected build process or listener owner",
    )
}

pub(super) fn empty(ctx: &Context) -> io::Result<()> {
    require(
        listeners(&ctx.here)?.is_empty(),
        "unexpected build listener",
    )?;
    roster(ctx, &ctx.here, None, &Roster::new())
}

pub(super) fn observe(ctx: &Context, peer: &Identity) -> io::Result<Option<Live>> {
    observe_idle(ctx, peer, &Roster::new())
}
pub(super) fn observe_idle(
    ctx: &Context,
    peer: &Identity,
    idle: &Roster,
) -> io::Result<Option<Live>> {
    let first = listeners(peer)?;
    let Some((pid, address)) = metadata(ctx)? else {
        require(first.is_empty(), "listener without metadata")?;
        roster(ctx, peer, None, idle)?;
        return Ok(None);
    };
    let [listener] = first.as_slice() else {
        return Err(bad("expected one build listener"));
    };
    require(
        listener.address == address && pid != peer.pid,
        "server and TCP endpoint disagree",
    )?;
    let server = ctx.java(peer, pid)?;
    roster(ctx, peer, Some((pid, listener)), idle)?;
    require(
        first == listeners(peer)?
            && metadata(ctx)? == Some((pid, address))
            && ctx.java(peer, pid)? == server,
        "changed server during observation",
    )?;
    Ok(Some(Live {
        server,
        listener: listener.clone(),
    }))
}
