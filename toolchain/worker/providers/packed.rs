impl Packed {
    pub(crate) fn for_provider(&self) -> Self {
        Self::new(self.nodes.to_vec(), &self.order.to_vec())
    }
}
