// An Opened cannot be shared. Only duplicate pure, unresolved tables as
// constructed in Opened::read. Each copy must go through TablesRead::on.
impl Clone for TablesRead {
    fn clone(&self) -> Self {
        let item = &self.0;
        assert!(item.level_ids.is_empty());
        assert!(item.names.iter().all(Option::is_none));
        assert!(item.targets.iter().all(Option::is_none));
        assert!(item.local.iter().all(Option::is_none));
        assert!(item.local_cons.is_empty() && item.latest.is_empty());
        Self(Opened {
            bytes: item.bytes.clone(),
            begins: item.begins.clone(),
            text: item.text.clone(),
            strings: item.strings.clone(),
            names: vec![None; item.strings.len()],
            levels: item.levels.clone(),
            level_ids: Vec::new(),
            refs: item.refs.clone(),
            targets: vec![None; item.refs.len()],
            local: vec![None; item.local.len()],
            local_cons: Map::new(),
            latest: Vec::new(),
        })
    }
}
