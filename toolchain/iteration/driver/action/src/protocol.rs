use super::*;
const MAX: usize = 2 * 1024 * 1024;
type Pins = Map<Map<(String, String)>>;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Scope {
    pub argv_sha256: String,
    pub primary: String,
    pub role: String,
    pub mnemonic: String,
    pub label: String,
    pub inputs: Files,
    pub listed: Vec<String>,
    pub outputs: Files,
    pub exit: u8,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Seed {
    pub phase: String,
    pub build: String,
    pub receipt_sha256: String,
    pub role: String,
    pub files: Map<files::Stamp>,
    pub excluded: Files,
    pub root: files::Stamp,
    pub records: Option<files::Stamp>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Permit {
    pub hello: Value,
    pub phase: String,
    pub build: String,
    pub graph_sha256: String,
    pub scope: Scope,
    pub seed: Option<Seed>,
}

pub fn uuid(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 36
        && b[14] == b'4'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
        && [8, 13, 18, 23].iter().all(|&i| b[i] == b'-')
        && hex(&s.replace('-', ""), 32)
}

fn approved<'a>(pins: &'a Pins, phase: &str, key: &str) -> Result<&'a (String, String)> {
    pins.get(phase)
        .and_then(|p| p.get(key))
        .ok_or_else(|| bad("unapproved pilot action"))
}

impl Permit {
    pub fn validate(&self, hello: &Value, words: &[String]) -> Result<()> {
        let s = &self.scope;
        require(
            &self.hello == hello
                && uuid(&self.build)
                && self.graph_sha256 == GRAPH
                && words.first().is_some_and(|w| w == DRIVER)
                && fingerprint(words)? == s.argv_sha256
                && hello["argvSha256"] == s.argv_sha256,
            "wrong invocation",
        )?;
        let pins: Pins = serde_json::from_slice(include_bytes!("pins.json"))?;
        let key = &s.argv_sha256;
        require(
            fingerprint(s)? == approved(&pins, &self.phase, key)?.0,
            "different action scope",
        )?;
        let expected = match (self.phase.as_str(), s.role.as_str()) {
            (_, "") | ("cold" | "control", _) => None,
            ("changed", _) => Some("cold"),
            ("broken" | "repair", _) => Some("changed"),
            _ => return Err(bad("unknown view")),
        };
        match (&self.seed, expected) {
            (None, None) => Ok(()),
            (Some(seed), Some(prior)) => {
                require(
                    seed.phase == prior
                        && seed.role == s.role
                        && s.primary == format!("{APP}{}", s.role)
                        && uuid(&seed.build)
                        && seed.build != self.build
                        && hex(&seed.receipt_sha256, 64),
                    "wrong seed origin",
                )?;
                let roster = cache::roster(seed)?;
                require(
                    fingerprint(&roster)? == approved(&pins, prior, key)?.1,
                    "unauthorized declaration roster",
                )
            }
            _ => Err(bad("wrong transfer role or history")),
        }
    }
}

pub fn send(stream: &mut UnixStream, v: &Value) -> Result<()> {
    let raw = serde_json::to_vec(v)?;
    require(raw.len() <= MAX, "response too large")?;
    stream.write_all(&(raw.len() as u32).to_be_bytes())?;
    stream.write_all(&raw)
}

pub fn receive<T: serde::de::DeserializeOwned + Serialize>(stream: &mut UnixStream) -> Result<T> {
    let mut header = [0; 4];
    stream.read_exact(&mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    require(n > 0 && n <= MAX, "frame length")?;
    let mut data = vec![0; n];
    stream.read_exact(&mut data)?;
    let parsed: T = serde_json::from_slice(&data)?;
    require(fingerprint(&parsed)? == digest(&data), "noncanonical frame")?;
    Ok(parsed)
}

pub fn random() -> Result<String> {
    let mut value = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut value)?;
    Ok(digest(value))
}

pub fn alive(stream: &mut UnixStream) -> Result<()> {
    stream.set_nonblocking(true)?;
    let result = stream.read(&mut [0]);
    stream.set_nonblocking(false)?;
    require(
        result.is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock),
        "operator disconnected or wrote early",
    )
}
