// A lower template cannot denote a name, level, target or term in another
// session. Op fields are positions within this exact item. Only the current
// resolver and the current Terms::draft create such handles.
//
// Scope of the optimization:
//  * Direct: the normal Opened::decode installation is already unshared.
//  * Isolated: one ordinary definition in a freshly decoded SDK cluster.
//    Preparing::made is empty at entry and first_nodes() inserts only after
//    the entire item. There is NO later item, so no reader of those inserts.
//    Keep even repeated equal nodes separate, as in the cold path.
// Multi-item clusters, partially retained bodies, seals, held declarations,
// promises, assumptions and data/record definitions keep the earlier path.
impl Sequence {
    pub(super) fn materialize(
        &self,
        d: &mut Decoder<'_>,
        rx: &dyn Receiver,
        definition: bool,
    ) -> Result<Option<Vec<TmId>>, DecodeError> {
        let Some(old) = self.old.as_ref().filter(|_| definition) else {
            return Ok(None);
        };
        let rows = d.runs.as_ref().expect("eligible template");
        if !self.direct && !self.isolated {
            return Ok(None);
        }
        if self.direct {
            if !rows.shares_nothing {
                return Ok(None);
            }
        } else if !(rx.fresh_table()
            && d.local.as_slice() == [None]
            && rows.marks.is_empty()
            && rows.stated.is_empty()
            && rows.levels.is_empty()
            && rows.new_args.is_empty()
            && rows.new_fields.is_empty()
            && rows.args.is_empty()
            && rows.fields.is_empty()
            && !rows.shares_nothing)
        {
            return Err(d.r.err("nonempty receiver of isolated SDK definition"));
        }
        let mut ids = Vec::with_capacity(old.code.len());
        let mut placed = 0;
        let ts = rx.terms();
        if self.isolated {
            d.runs.as_mut().unwrap().shares_nothing = true;
        }
        // Every remaining lane has a dedicated draft. Instantiate positional
        // operands into this draft, keeping one actual slot per node. A cold
        // lane already checked each op against the native decoder in situ.
        // In particular a pair names earlier positions, never global handles.
        // No scheduling, scope, arity or kernel check is memoized here.
        for (i, op) in old.code.iter().enumerate() {
            d.above_new = false;
            let resolved = match op.form {
                Form::Var(v) => Some(Tm::Var(Ix(v))),
                Form::App(f, x) => Some(Tm::App(ids[f as usize], ids[x as usize])),
                Form::Type(j) => Some(Tm::Type(d.level_ids[j as usize])),
                // Names, targets, literals, constructors, fields and other
                // terms need current data. Use the same resolver for them.
                _ => None,
            };
            let tm = if let Some(t) = resolved {
                d.r.pos = op.end as usize;
                placed += 1;
                t
            } else {
                op.apply(d, rx, i, &ids)?
            };
            let slot = ts.draft(&mut d.runs.as_mut().unwrap().draft, tm);
            ids.push(slot);
        }
        // A genuine new write in the fresh arena. The only omitted local work
        // is the dead sharing index of the last and only cluster item.
        let at = d.runs.as_mut().unwrap().write(ts);
        ids.iter_mut().for_each(|t| *t = at.tm(*t));
        let counters = if self.direct {
            &self.run.files
        } else {
            &self.run.packets
        };
        counters.layout.fetch_add(1, Relaxed);
        counters.assigned.fetch_add(ids.len() as u64, Relaxed);
        counters.placed.fetch_add(placed, Relaxed);
        Ok(Some(ids))
    }
}

// Even a change to the frame which alters its shape (and hence the DAG
// lookup key) is refused for a registered singleton. No extra copy of the
// body. Coverage is confined to this sealed role and successful session.
#[derive(Default)]
struct SingletonMap(BTreeMap<(u8, Arc<str>, u32), ((usize, usize), Arc<Block>)>);
impl Ticket {
    pub(super) fn guard(&self, r: &Reader<'_>) -> Result<(), DecodeError> {
        if let Owner::Part(slot, module, span, cluster) = &*self.owner
            && let Some(previous) = &self.run.prior
            && let Some((before, block)) = previous.frames.0.get(&(*slot, module.clone(), *cluster))
            && (before != span || block.raw.as_ref() != r.bytes)
        {
            self.retire();
            return Err(r.err("different immutable DAG bytes"));
        }
        Ok(())
    }
}
