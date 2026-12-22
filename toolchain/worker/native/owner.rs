// This module lives inside interface::provenance in the disposable worker only.
// Nothing here is an authority channel. Probe's authenticated immutable input
// list and the compiler's existing read_theorems checks remain mandatory.
use crate::project::Project;
use std::collections::BTreeSet;

pub(crate) struct Contract {
    pub(crate) pin: String,
    pub(crate) invocation: Vec<u8>,
    pub(crate) turn: u8,
    pub(crate) providers: Vec<Packet>,
}

#[derive(Hash)]
pub(crate) struct Packet {
    path: String,
    stamp: String,
    start: u64,
    length: u64,
    records: Arc<[u8]>,
    checksum: [u8; 16],
    hash: [u8; 32],
    pub(crate) labels: BTreeSet<String>,
}

impl Stored {
    // Capture only the bytes that the actual Rattle caller passed to
    // Project::add_stored_interface, in the bounded engineering role.
    pub(crate) fn sent_by_sdk(
        &mut self,
        records: &[u8],
        checksum: &[u8],
        shared: bool,
        passed_on: bool,
    ) {
        if self.path.starts_with(ROOT)
            && self.path.ends_with(".theorem")
            && shared
            && !passed_on
            && (1..=32 << 20).contains(&records.len())
            && let Ok(sum) = checksum.try_into()
            && std::env::var_os("PROVEN_PRELUDE").is_some()
        {
            self.sdk_record = Some((Arc::from(records), sum));
        }
    }
}

impl Interface {
    pub(crate) fn exported_names(&self) -> BTreeSet<String> {
        self.head
            .libraries()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect()
    }
}

impl Probe {
    pub(crate) fn is_final_role(&self) -> bool {
        self.role == "verdict"
    }
    pub(crate) fn certificate(&self, project: &Project) -> io::Result<Contract> {
        let mut providers = Vec::new();
        let mut names = BTreeSet::new();
        require(self.is_final_role() && self.files.len() == CRATES.len())?;
        for (i, (file, id)) in self.files.iter().enumerate() {
            let Some((original, false)) = project.interfaces.get(i) else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            let Body::ByNeed(f, _) = &file.body else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            let (records, checksum) = f.sdk_record.as_ref().ok_or(io::ErrorKind::InvalidData)?;
            require(
                Arc::ptr_eq(file, original)
                    && f.path == format!("{ROOT}{}/{}.theorem", CRATES[i], CRATES[i])
                    && f.measured.get().is_some_and(|(round, slot)| {
                        Arc::ptr_eq(round, &self.unit) && *slot as usize == i
                    }),
            )?;
            same_file(f, id)?;
            let labels = file.exported_names();
            require(
                !labels.is_empty()
                    && labels.is_subset(&project.shared)
                    && labels
                        .iter()
                        .all(|n| n != "Program" && !n.starts_with("Quoted-")),
            )?;
            names.extend(labels.iter().cloned());
            providers.push(Packet {
                path: f.path.clone(),
                stamp: id.clone(),
                start: f.start,
                length: f.length as u64,
                records: records.clone(),
                checksum: *checksum,
                hash: file.head.hash,
                labels,
            });
        }
        // The current application is forbidden to double as the SDK.
        for (other, _) in project.interfaces.iter().skip(providers.len()) {
            require(names.is_disjoint(&other.exported_names()))?;
        }
        Ok(Contract {
            pin: self.pin.clone(),
            invocation: self.invocation.clone(),
            turn: self.turn,
            providers,
        })
    }
}

impl Packet {
    pub(crate) fn append_to(&self, lower: &mut Project) -> io::Result<()> {
        let count = lower.interfaces.len();
        // Reopen only on the first cold call, through the original in-tree
        // validation, full damage scan, and the original sharing convention.
        lower.add_stored_interface(
            &self.records,
            &self.path,
            self.start,
            self.length,
            &self.checksum,
            true,
            false,
        );
        require(lower.problems.is_empty() && lower.interfaces.len() == count + 1)?;
        let (file, passed) = &lower.interfaces[count];
        let Body::ByNeed(f, _) = &file.body else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        same_file(f, &self.stamp)?;
        require(
            !passed
                && file.head.hash == self.hash
                && file.exported_names() == self.labels
                && f.start == self.start
                && f.length as u64 == self.length,
        )
    }
}
