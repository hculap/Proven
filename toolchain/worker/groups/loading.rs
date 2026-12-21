// An independent binary body in a current ready set. No kernel object,
// definition ID or term belongs to an earlier call. The wire reader still
// has to authenticate its image against this exact item's bytes.
pub struct ReadySdkBody<'a> {
    pub bytes: &'a [u8],
    pub under: String,
    pub numbering: crate::binary::Numbering,
    pub reader: crate::binary::measured_wire::Window,
    pub prepared: std::time::Duration,
    pub name: Option<String>,
}

pub const SDK_WIDTH: usize = 8;
pub const SDK_PACKET: usize = 32 * 1024;

impl<G: std::borrow::BorrowMut<Globals>> Session<G> {
    /// Grouped form of load_items_trusted restricted to small independent
    /// definitions. As in load_bodies, all decoding precedes admission.
    /// No text, data, bodyless, unmeasured or cross-dependent inputs.
    pub fn load_ready_sdk(
        &mut self,
        bodies: &mut [ReadySdkBody<'_>],
        grant: TrustedAdmission,
    ) -> Result<Outcome, FrontError> {
        let guarded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let at = std::time::Instant::now();
            let fault = |message: &str| crate::binary::DecodeError {
                offset: 0,
                message: message.to_string(),
                at_a_limit: false,
            };
            let current = &self.bodyless;
            let globals = table_mut(&mut self.globals);
            let mut combine = || {
                if !(2..=SDK_WIDTH).contains(&bodies.len())
                    || !self.items.is_empty()
                    || self.measured.is_some()
                    || self.numbering.is_some()
                    || !matches!(current, crate::binary::Bodyless::OfAPart(v) if v.is_empty())
                {
                    return Err(fault("invalid measured SDK set"));
                }
                let mut all = crate::binary::Decoded {
                    items: Vec::with_capacity(bodies.len()),
                    names: Vec::with_capacity(bodies.len()),
                    data_sigs: Vec::new(),
                };
                for body in bodies.iter_mut() {
                    if !(1..=SDK_PACKET).contains(&body.bytes.len())
                        || body.under.len() < 2
                        || !body.under.ends_with('.')
                        || body.name.is_some()
                        || !body.reader.preceded()
                        || body.numbering.first > body.numbering.last
                    {
                        return Err(fault("unmeasured or invalid SDK definition"));
                    }
                    // Every packet has a distinct reader and independent
                    // sharing table, as when resolving each one separately.
                    globals.discard_open_terms();
                    let began = std::time::Instant::now();
                    let one = crate::binary::decode_for(
                        body.bytes,
                        globals,
                        &body.under,
                        current,
                        Some(body.numbering),
                        Some(&mut body.reader),
                    );
                    body.prepared = began.elapsed();
                    let one = one?;
                    if !matches!(&one.items[..], [PreparedItem::Def(_)])
                        || one.names.len() != 1
                        || !one.data_sigs.is_empty()
                        || !one.names[0].starts_with(&body.under)
                        || all.names.contains(&one.names[0])
                    {
                        return Err(fault("expected exactly one distinct SDK definition"));
                    }
                    body.name = Some(one.names[0].clone());
                    all.items.extend(one.items);
                    all.names.extend(one.names);
                }
                Ok(all)
            };
            let decoded = combine();
            self.stats.preparing = at.elapsed();
            self.admit_decoded(decoded, Admit::Trust(grant))
        }));
        self.release_prepared(guarded)
    }
}
