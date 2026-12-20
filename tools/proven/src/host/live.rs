//! Small, native client for the protected tests shipped with an SDK
//! project. The acceptance oracle and wire adversaries live separately.
use super::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Child, Stdio};
use std::thread;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Exchange {
    method: String,
    target: String,
    content: Option<String>,
    status: u16,
    body: Option<Value>,
    document: bool,
}
fn assertion(test: bool, reason: impl Into<String>) -> Checks<()> {
    if test {
        return Ok(());
    }
    Err(vec![Diagnostic::error(
        5,
        "test",
        "HTTP_MISMATCH",
        reason,
        "Inspect the request and response against the protected case.",
    )])
}
fn check(raw: &[u8], case: &Exchange, document: &[u8]) -> Checks<()> {
    let Some(offset) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return assertion(false, "Missing header separator");
    };
    let text =
        std::str::from_utf8(&raw[..offset]).map_err(|_| testing::failure("Malformed headers"))?;
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("");
    assertion(
        status.starts_with(&format!("HTTP/1.1 {} ", case.status)),
        format!("Unexpected status {status}"),
    )?;
    let mut headers = BTreeMap::new();
    for line in lines {
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| testing::failure("Invalid response header"))?;
        assertion(
            headers
                .insert(k.to_ascii_lowercase(), v.trim().to_ascii_lowercase())
                .is_none(),
            "Duplicate response header",
        )?;
    }
    let body = &raw[offset + 4..];
    for (name, value) in [
        ("connection", "close".into()),
        ("content-type", "application/json".into()),
        ("content-length", body.len().to_string()),
    ] {
        assertion(
            headers.get(name) == Some(&value),
            format!("Response header {name}"),
        )?;
    }
    assertion(
        !headers.contains_key("transfer-encoding"),
        "Unexpected transfer encoding",
    )?;
    if case.document {
        assertion(body == document, "OpenAPI differs from reviewed bytes")
    } else {
        let actual: Value =
            serde_json::from_slice(body).map_err(|_| testing::failure("Invalid JSON response"))?;
        assertion(
            Some(&actual) == case.body.as_ref(),
            "Response differs from reviewed example",
        )
    }
}

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn check_identity(binary: &Path, expected: &str) -> Checks<()> {
    direct(binary)?;
    require(
        file_digest(binary).map_err(tool)? == expected,
        "ELF_MISMATCH",
        "The executable does not match the reviewed verdict",
    )
}

pub fn stream(root: &Path) -> Checks<fs::File> {
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(root)
        .map_err(tool)
}

pub fn exercise(
    run: &Run,
    proof: &store::Proof,
    id: &str,
    cases: &[Exchange],
    control: &Control,
) -> Checks<store::ResultRow> {
    require(
        !cases.is_empty() && safe_name(id),
        "TEST_CASE",
        "Missing test examples",
    )?;
    let dir = if run.state.subset.is_some() {
        format!("subset/http/{id}")
    } else {
        format!("tests/http/{id}")
    };
    let root = mkdirs(&run.directory, &dir)?;
    let executable = checked_file(&run.directory, &proof.executable)?;
    let address = root.join("address");
    check_identity(&executable, &proof.identity)?;
    control.check()?;
    let mut service = Service(
        std::process::Command::new(&executable)
            .current_dir(&root)
            .env_clear()
            .arg("0")
            .stdin(Stdio::null())
            .stdout(stream(&address)?)
            .stderr(stream(&root.join("stderr"))?)
            .spawn()
            .map_err(tool)?,
    );
    let began = Instant::now();
    let socket = loop {
        control.check()?;
        if let Some(s) = service.0.try_wait().map_err(tool)? {
            return Err(tool(format!("Unexpected service exit {s}")));
        }
        let line = fs::read_to_string(&address).map_err(tool)?;
        if let Some(text) = line.strip_suffix('\n') {
            break text.parse::<SocketAddr>().map_err(tool)?;
        }
        if began.elapsed() > Duration::from_secs(8) {
            return Err(tool("Service startup timeout"));
        }
        thread::sleep(Duration::from_millis(10));
    };
    require(
        socket.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) && socket.port() != 0,
        "TEST_ADDRESS",
        "Expected an IPv4 loopback service",
    )?;
    let pid = service.0.id();
    let live = PathBuf::from(format!("/proc/{pid}/exe"));
    // procfs exposes the actual running image via a kernel magic link.
    // Follow this fixed path only, never a project-selected link.
    let observed = || fs::read(&live).map(|bytes| digest(&bytes)).map_err(tool);
    let digest = observed()?;
    require(
        digest == proof.identity && fs::read_link(&live).map_err(tool)? == executable,
        "LIVE_IMAGE",
        "Unexpected live image",
    )?;
    let document = read(&run.directory, "openapi.json")?;
    let mut evidence = vec![format!("{dir}/observed.json")];
    let mut reason = String::new();
    for (index, case) in cases.iter().enumerate() {
        control.check()?;
        require(
            matches!(case.method.as_str(), "GET" | "POST")
                && case.target.starts_with('/')
                && !case
                    .target
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
                && case.document != case.body.is_some(),
            "BAD_CASE",
            "Malformed request fixture",
        )?;
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {socket}\r\nConnection: close\r\n",
            case.method, case.target
        );
        if let Some(body) = &case.content {
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ));
        } else {
            request.push_str("\r\n");
        }
        let mut stream =
            TcpStream::connect_timeout(&socket, Duration::from_secs(2)).map_err(tool)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(8)))
            .map_err(tool)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .map_err(tool)?;
        stream.write_all(request.as_bytes()).map_err(tool)?;
        let mut response = Vec::new();
        stream
            .take(2 * 1024 * 1024 + 1)
            .read_to_end(&mut response)
            .map_err(tool)?;
        for (kind, bytes) in [
            ("request", request.as_bytes()),
            ("response", response.as_slice()),
        ] {
            let path = format!("{dir}/{index}.{kind}");
            write(&run.directory, &path, bytes)?;
            evidence.push(path);
        }
        if let Err(issues) = check(&response, case, &document) {
            for d in issues {
                reason.push_str(&format!("{index} {}. ", d.message));
            }
        }
        require(
            service.0.try_wait().map_err(tool)?.is_none() && observed()? == digest,
            "SERVICE_RESTART",
            "Unexpected service restart",
        )?;
    }
    drop(service);
    check_identity(&executable, &digest)?;
    let passed = reason.is_empty();
    if passed {
        reason = format!("{} published application exchanges matched.", cases.len());
    }
    let detail = json!({"id":id,"runId":run.id(),"executedSha256":digest,"pid":pid,"address":socket,"cases":cases,"passed":passed,"reason":reason});
    json(&root, "observed.json", &detail)?;
    run.row(id, passed, true, evidence, reason, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_headers_and_payload() {
        let case = Exchange {
            method: "GET".into(),
            target: "/".into(),
            status: 200,
            body: Some(json!({"ok":true})),
            content: None,
            document: false,
        };
        let response = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        check(response.as_bytes(), &case, &[]).unwrap();
        for changed in [
            response.replace("200", "201"),
            response.replace("11\r", "12\r"),
            response.replace("true", "null"),
            response.replace("close", "keep-alive"),
        ] {
            assert_eq!(
                exit_code(&check(changed.as_bytes(), &case, &[]).unwrap_err()),
                5
            );
        }
    }
}
