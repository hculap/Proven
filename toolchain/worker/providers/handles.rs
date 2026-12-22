impl Handles {
    // They were numbered by the original Project::add_module. Copy only
    // fresh location mappings attached to the selected SDK definitions.
    pub(crate) fn retain_provider(&mut self, original: &Handles, module: &Module) -> bool {
        for d in &module.definitions {
            let at = d.location_id;
            if d.snippet_ids().next().is_some() || original.written_in(at).is_some() {
                return false;
            }
            if at != NO_LOCATION {
                let location = original.location_id(at);
                if location == NO_LOCATION || self.taken.insert(at, location).is_some() {
                    return false;
                }
            }
        }
        true
    }
}
