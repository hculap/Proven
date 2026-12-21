// No load judgment or globals. Only successfully decoded rows and the
// unresolved directory and kernel item tables can become templates.
pub(crate) struct LowerTemplate {
    parsed: crate::by_need::Apart,
    rows: rows::Rows,
    line: std::sync::Arc<[u8]>,
}

impl LowerTemplate {
    pub(crate) fn capture(rest: &TakenApart, header: &Header) -> Option<Self> {
        let items = rest.items.as_ref().ok()?;
        let decoded = rest.interface.as_ref()?;
        let rows = &decoded.rows;
        if !items.lower_ready()
            || decoded.lacks.is_err()
            || rest.shows.is_none()
            || !rows
                .globals
                .as_ref()
                .is_ok_and(|v| v.iter().all(|(a, b)| a.is_ok() && b.is_ok()))
            || !rows
                .derived
                .as_ref()
                .is_ok_and(|v| v.iter().all(Result::is_ok))
            || !rows
                .exports
                .as_ref()
                .is_ok_and(|v| v.iter().all(Result::is_ok))
            || !rows
                .uses
                .as_ref()
                .is_ok_and(|v| v.iter().all(Result::is_ok))
            || !rows
                .modules
                .as_ref()
                .is_ok_and(|v| v.iter().all(|r| r.as_ref().is_ok_and(|(_, it)| it.is_ok())))
            || rows.beside_a_child.is_err()
            || rows.blocks.is_err()
        {
            return None;
        }
        Some(Self {
            parsed: items.clone(),
            rows: rows.clone(),
            line: header.interface_line.clone()?,
        })
    }

    pub(crate) fn fresh(
        &self,
        bytes: &[u8],
        header: &Header,
        shows: Option<std::sync::Arc<Shown>>,
    ) -> Option<TakenApart> {
        if header.interface_line.as_deref()? != self.line.as_ref() {
            return None;
        }
        let current = header.interface()?;
        Some(TakenApart {
            items: Ok(self.parsed.clone()),
            shows: shows.or_else(|| header.shown(bytes).ok().map(std::sync::Arc::new)),
            interface: Some(InterfaceRead {
                rows: self.rows.clone(),
                lacks: header.states_what_its_rows_lack(),
                items: Object(current).items_named().map(str::to_string).collect(),
            }),
        })
    }
}
