// A previously measured shape is a scheduling hint. It never authenticates
// the current load, which still opens, checks and admits every packet.
fn full_definition(
    globals: &Globals,
    ids: &[ItemRef],
    numbering: antt_text::binary::Numbering,
    module: &str,
) -> bool {
    let [ItemRef::Def(d)] = ids else { return false };
    globals.def(*d).is_some_and(|definition| {
        matches!(definition.body, antt_terms::globals::DefBody::Checked(_))
            && definition.home as usize == module.len() + 1
            && definition.unfold_rank == numbering.first
    })
}

pub(crate) struct ReadyMember<'a> {
    pub open: &'a Opened,
    pub part: &'a crate::session::tree::Part,
    pub rank: u64,
    pub c: u32,
    pub k: usize,
}

impl<'a> ReadyMember<'a> {
    fn owner(&self) -> Option<&'a crate::session::measured_parts::Origin> {
        let owner = self.open.measured.as_ref()?;
        let source = (self.part.0).3.as_ref()?;
        (Arc::ptr_eq(owner, source)
            && self.open.axioms.is_empty()
            && self.part.1.refused.is_empty())
        .then_some(&**owner)
    }
    pub(crate) fn may_group(&self) -> bool {
        self.owner()
            .is_some_and(|o| o.suggests_one(&self.part.1.module, self.c))
    }

    fn prepare(
        &self,
        after: u128,
    ) -> Result<(antt_text::session::ReadySdkBody<'a>, Vec<(&'a str, Rests)>), String> {
        let source = self.owner().ok_or("lost SDK provider")?;
        let index = Index::of(&self.part.0, &self.part.1);
        let module = &self.part.1.module;
        let c = index.cluster(self.c as usize)?;
        if index.holds(self.c as usize) != shelf::Holds::Definition || c.left_out || c.record {
            return Err("unavailable SDK definition".into());
        }
        let mut rests = Vec::new();
        go_through_rests(
            &mut reading(c.lists),
            |name, it| rests.push((name, it)),
            |_, _, _| {},
        )?;
        if rests.len() != 1 {
            return Err("SDK declaration count changed".into());
        }
        let all = crate::session::numbered(self.rank);
        let numbering = antt_text::binary::Numbering {
            first: all.first + index.items_before(self.c as usize) as u128,
            last: all.last,
            after,
        };
        let request = antt_text::session::ReadySdkBody {
            bytes: c.items,
            under: format!("{module}."),
            numbering,
            reader: source.start_peer(module, self.c)?,
            prepared: Default::default(),
            name: None,
        };
        Ok((request, rests))
    }
}

/// A bounded set of already ready SDK peers, in the same order as the
/// upstream queue. Errors invalidate the entire current context.
pub(crate) fn give_ready_sdk(
    group: &[ReadyMember<'_>],
    after: u128,
    hand: &mut Globals,
) -> Result<(Vec<Taken>, usize), crate::by_need::NotEntered> {
    // A withdrawn or rejected subset never becomes visible to peers.
    // The published set remains confined to the current native session.
    hand.begin_group();
    let mut answer = admit_ready_sdk(group, after, hand);
    let stood = hand.end_group(answer.is_ok());
    if !stood && answer.is_ok() {
        answer = Err((
            group[0].k,
            Refused::PartWay("another hand claimed an SDK name".into()),
        ));
    }
    if answer.is_err() {
        for g in group {
            if let Some(owner) = &g.open.measured {
                owner.cancel_ready();
            }
        }
    }
    answer
}

fn admit_ready_sdk(
    group: &[ReadyMember<'_>],
    after: u128,
    hand: &mut Globals,
) -> Result<(Vec<Taken>, usize), crate::by_need::NotEntered> {
    let timer = crate::session::measured_parts::Clock::new();
    let refuse = |i: usize, why: String| (group[i].k, Refused::PartWay(why));
    let first = group[0]
        .owner()
        .ok_or_else(|| refuse(0, "no measured SDK material".into()))?;
    let mut tasks = Vec::with_capacity(group.len());
    let mut declared = Vec::with_capacity(group.len());
    for (i, g) in group.iter().enumerate() {
        if !g.owner().is_some_and(|it| first.same_round(it)) {
            return Err(refuse(i, "mixed SDK provider".into()));
        }
        let (body, rests) = g.prepare(after).map_err(|why| refuse(i, why))?;
        tasks.push(body);
        declared.push(rests);
    }
    let bodyless = antt_text::binary::Bodyless::OfAPart(Vec::new());
    let mut session = antt_text::Session::on_globals(&mut *hand).taking_bodyless(bodyless);
    let begun = std::time::Instant::now();
    let (outcome, came) = crate::artifact::ready_sdk_unnoted(&mut session, &mut tasks);
    let elapsed = begun.elapsed();
    let bytes = tasks.iter().map(|b| b.bytes.len()).sum::<usize>();
    let preparing = tasks
        .iter()
        .map(|b| b.prepared)
        .sum::<std::time::Duration>();
    timer.peers(group.len(), bytes, preparing);
    if let Err(e) = outcome {
        let failed = tasks
            .iter()
            .position(|b| {
                b.name.is_none()
                    || e.definition
                        .as_ref()
                        .is_some_and(|name| Some(name) == b.name.as_ref())
            })
            .unwrap_or(0);
        let who = &group[failed];
        let none = came.is_empty() && who.open.entered == 0;
        let why = crate::artifact::refused_for(e, none, |m| {
            if none {
                Refused::NothingAdmitted(m)
            } else {
                Refused::PartWay(m)
            }
        });
        return Err((who.k, why));
    }
    if came.len() != group.len() || session.items().len() != group.len() {
        return Err(refuse(0, "incomplete SDK cohort".into()));
    }
    let mut ready = Vec::with_capacity(group.len());
    let globals = session.globals();
    // These are actual installed definitions. Enforce independence again on
    // their new kernel mentions, not only on scheduling metadata.
    for (i, body) in tasks.into_iter().enumerate() {
        let g = &group[i];
        let module = &g.part.1.module;
        let ItemRef::Def(d) = came[i] else {
            return Err(refuse(i, "expected SDK definition".into()));
        };
        if !full_definition(globals, &came[i..=i], body.numbering, module)
            || globals
                .def(d)
                .is_none_or(|d| d.mentions.iter().any(|other| came.contains(other)))
            || came[..i].contains(&came[i])
            || body.name.as_deref() != Some(crate::artifact::item_name(globals, came[i]))
        {
            return Err(refuse(
                i,
                "inconsistent SDK definition, dependency or order".into(),
            ));
        }
        let stated = |name: &str| {
            let then = declared[i]
                .iter()
                .find(|(of, _)| Some(*of) == name.get(module.len() + 1..));
            then.map(|it| it.1)
        };
        let one = Taken::of(&session, (None, vec![came[i]]), stated);
        if one.came[0].1.is_none() {
            return Err(refuse(i, "missing SDK ownership metadata".into()));
        }
        // Per-role counters aggregate these measurements. Account for the
        // single shared admission exactly once.
        let duration = if i == 0 {
            body.prepared + elapsed.saturating_sub(preparing)
        } else {
            body.prepared
        };
        g.open
            .measured
            .as_ref()
            .unwrap()
            .end(
                g.c,
                body.bytes,
                true,
                Some(body.reader),
                body.prepared,
                duration,
                true,
            )
            .map_err(|e| refuse(i, e))?;
        ready.push(one);
    }
    Ok((ready, bytes))
}
