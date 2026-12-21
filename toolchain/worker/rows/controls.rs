// Append inside measured_parts only for the isolated ARM controls.
#[cfg(test)]
#[test]
fn proven_row_origin_controls() {
    let v = serde_json::json!({
        "kind":"def", "name":"n", "kernel":{"def":"Test.n"},
        "set":[], "axiom":false, "levels":[], "telescope":[],
        "determined":[], "module":[], "unfoldable":false, "private":false,
        "pattern":false
    });
    let b = serde_json::to_vec(&v).unwrap();
    let provider = |r: &Arc<Round>| Origin::tag(r, 2, "Test", 4..505);
    let r = Round::begin(None, true);
    let a = provider(&r);
    a.remember_row("Test", 7, &b, &v, 3).unwrap();
    assert!(a.find_row("Test", 7, &b).unwrap().is_none());
    assert!(r.finish(false).0.is_none());
    let r = Round::begin(None, true);
    let a = provider(&r);
    for _ in 0..2 {
        a.remember_row("Test", 7, &b, &v, 3).unwrap();
    }
    a.remember_row("Test", 8, &[0; MAX_ROW + 1], &v, 3).unwrap();
    let retained = r.finish(true).0.unwrap();
    assert_eq!(retained.rows.entries.len(), 1);
    assert_eq!(retained.rows.charge, 2048 + 32*b.len());
    assert!(retained.items.is_empty());
    assert!(a.find_row("Test", 7, &b).is_err());
    let next = || Round::begin(Some(retained.clone()), true);
    let r = next();
    let a = provider(&r);
    let parsed = a.find_row("Test", 7, &b).unwrap().unwrap();
    assert_eq!(parsed.row, syntax::Global::of_json(&v).unwrap());
    assert_eq!(parsed.declared, syntax::Declared::of_json(&v).unwrap());
    assert_eq!(parsed.marks, 3);
    assert!(a.find_row("Test", 8, &b).unwrap().is_none());
    let other = Origin::tag(&r, 1, "Test", 4..505);
    assert!(other.find_row("Test", 7, &b).unwrap().is_none());
    assert!(Arc::ptr_eq(&retained, &r.finish(true).0.unwrap()));
    for i in 0..7 {
        let r = next();
        let a = provider(&r);
        assert!(match i {
            0 => a.find_row("Test", 7, &b[..b.len()-1]).is_err(),
            1 => a.find_row("Other", 7, &b).is_err(),
            2 => a.find_row("Test", usize::MAX, &b).is_err(),
            3 => Origin::tag(&r, 2, "Test", 3..505).find_row("Test", 7, &b).is_err(),
            4 => Origin::tag(&r, 7, "Test", 4..505).find_row("Test", 7, &b).is_err(),
            5 => Origin::tag(&r, 2, "Test", 4..4).find_row("Test", 7, &b).is_err(),
            6 => a.find_row("Test", 7, &[b' '; 6]).is_err(),
            _ => unreachable!(),
        });
        assert!(a.find_row("Test", 7, &b).is_err());
        let end = r.finish(true);
        assert!(end.0.is_none() && !end.1);
    }
    let r = Round::begin(None, true);
    assert!(provider(&r).remember_row("Test", 7, b"{}", &serde_json::json!({}), 0).is_err());
    assert!(!r.finish(true).1);
}
