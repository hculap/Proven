// Repeat the compiler's representation exactly before division. Nothing
// mutable is shared with the actual check, no imports, bodies or levels
// are removed, and the synthetic caller compares both full fingerprints.
impl Module {
    pub(crate) fn for_provider(&self) -> Self {
        let mut copy = self.with_no_items();
        copy.below = self.below.clone();
        copy.cited_floors = self.cited_floors.clone();
        copy.signature = self.signature.clone();
        copy.passed_on = self.passed_on.clone();
        copy.passed_on_with_no_level = self.passed_on_with_no_level.clone();
        copy.withheld = self.withheld.clone();
        copy.authors_imports = self.authors_imports.clone();
        copy.has_wrong_parts = self.has_wrong_parts;
        copy.definitions = self
            .definitions
            .iter()
            .map(|d| Definition {
                name: d.name.clone(),
                ty: d.ty.for_provider(),
                body: d.body.for_provider(),
                opaque: d.opaque,
                location_id: d.location_id,
                signature: d.signature.clone(),
                numbered: d.numbered.clone(),
                names_levels: d.names_levels,
                numbers: d.numbers.clone(),
                cited: d.cited.clone(),
                snippets: d.snippets.clone(),
                sum_of_terms: OnceLock::new(),
            })
            .collect();
        copy
    }
}
