// Test-only adapter for an ordinary process in a throwaway ARM namespace.
// The exact real guest sibling topology remains a production prerequisite.
pub(crate) fn lab(pin: &str) -> io::Result<Guard> {
    let id = std::process::id();
    let peer = Path::new("/proc/self");
    let raw = file_text(&peer.join("status"))?;
    let parent = field(&raw, "PPid")?.parse().unwrap();
    let groups = field(&raw, "Groups")?.to_owned();
    let user = owner(&peer.metadata()?);
    status(&raw, id, id, parent, user, &groups)?;
    let start = stat(&file_text(&peer.join("stat"))?, id, parent, id)?;
    Guard::open(pin, user, groups, start, namespaces(peer)?, parent)
}
