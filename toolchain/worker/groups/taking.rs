fn projection_anchor() {
    read_unnoted(session, CachedBodies::Single(items, module))
}

type SdkHeaders<'a> = [antt_text::session::ReadySdkBody<'a>];
enum CachedBodies<'a, 'b> {
    Single(&'a [u8], &'a str),
    Ready(&'a mut SdkHeaders<'b>),
}

pub(crate) fn ready_sdk_unnoted<G: std::borrow::BorrowMut<Globals>>(
    session: &mut antt_text::Session<G>,
    bodies: &mut SdkHeaders<'_>,
) -> (
    Result<antt_text::Outcome, antt_text::FrontError>,
    Vec<ItemRef>,
) {
    read_unnoted(session, CachedBodies::Ready(bodies))
}

fn read_unnoted<G: std::borrow::BorrowMut<Globals>>(
    session: &mut antt_text::Session<G>,
    bodies: CachedBodies<'_, '_>,
) -> (
    Result<antt_text::Outcome, antt_text::FrontError>,
    Vec<ItemRef>,
) {
    let before = session.items().len();
    let grant = cache_grant();
    let outcome = match bodies {
        CachedBodies::Single(items, module) => {
            session.load_items_trusted(items, &format!("{module}."), grant)
        }
        CachedBodies::Ready(ready) => session.load_ready_sdk(ready, grant),
    };
    (outcome, loaded_since(session, before))
}
