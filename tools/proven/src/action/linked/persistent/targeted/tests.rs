use super::*;

#[test]
fn rejects_partial_unknown_or_ambiguous_protobuf() {
    // When the stream is otherwise incomplete the nested diagnostic proves
    // we refused the illegal value before the final table counts were read.
    for (bytes, why) in [
        (&b"\x4a\x00"[..], "unknown graph field"),
        (b"\x00", "extra graph row"),
        (b"\x0b", "wrong wire type"),
        (b"\x8a\x00\x00", "nonminimal wire integer"),
        (
            b"\x0a\x04\x08\x01\x08\x01",
            "wrong or duplicated numeric field",
        ),
        (b"\x12\x03\x22\x01\xff", "invalid graph UTF-8"),
        (b"\x12\x03\xa0\x01\x01", "unknown graph field"),
        (b"\x12\x03\x42\x01\x00", "zero graph reference"),
        (b"\x0a\x04\x18\x01\x18\x01", "invalid boolean"),
        (b"\x12\x04\x28\x01\x08\x01", "noncanonical nested order"),
        (b"\x12\x05\x62\x03\x1a\x01a", "unknown graph field"),
        (b"\x12\xff\xff\xff\xff\x1f", "wire integer overflow"),
        (b"\x12\x03\x22\x01", "truncated wire field"),
        (b"\x12\x00", "missing graph rows"),
    ] {
        assert_eq!(wire::binary(bytes).unwrap_err().to_string(), why);
    }
    assert!(wire::binary(&vec![0; 8 * 1024 * 1024 + 1]).is_err());
    assert!(wire::binary(&[0x12, 0].repeat(750)).is_err());
    assert!(Reference::cold(b"{}").is_err());
}

#[test]
fn rejects_unknown_or_ambiguous_json() {
    for data in [
        r#"{"actions":[{"foreign":1}]}"#,
        r#"{"actions":[{"targetId":1,"\u0074argetId":2}]}"#,
        r#"{"actions":[{"targetId":0}]}"#,
        r#"{"actions":[{"targetId":4294967296}]}"#,
        r#"{"actions":[{"targetId":true}]}"#,
        r#"{"artifacts":[[1,2,true]]}"#,
        r#"{"actions":[{"paramFiles":[{"arguments":["one"],"unknown":true}]}]}"#,
        r#"{"actions":[]}"#,
    ] {
        assert!(wire::json(data.as_bytes()).is_err());
    }
}

#[test]
#[ignore = "PROVEN_GRAPH_FIXTURES must refer to the read-only verified 50920213675 result"]
fn authentic_graph_pairs_and_substitutions() -> Result<()> {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("PROVEN_GRAPH_FIXTURES").unwrap());
    let origin = Reference::cold(&fs::read(root.join("cold-graph/program.json"))?)?;
    for name in [
        "json1",
        "wire1-baseline",
        "wire1",
        "wire2-baseline",
        "wire2",
        "json2-baseline",
        "json2",
    ] {
        let data = fs::read(root.join(format!("{name}-wire/program.pb")))?;
        let current = Reference::cold(&fs::read(root.join(format!("{name}-graph/program.json")))?)?;
        origin.verify(&data)?;
        current.verify(&data)?;
        assert!(origin.verify(&data[..data.len() - 1]).is_err());
    }
    let mut data = fs::read(root.join("json1-wire/program.pb"))?;
    let original = wire::binary(&data)?;
    let altered = |f: fn(&mut Graph)| {
        let mut graph = original.clone();
        f(&mut graph);
        assert!(origin.compare(graph).is_err());
    };
    altered(|g| {
        g.actions
            .iter_mut()
            .find(|a| a.mnemonic == "RattleTheorem")
            .unwrap()
            .arguments[1] = "foreign".into()
    });
    altered(|g| {
        g.actions
            .iter_mut()
            .find(|a| a.mnemonic == "RattlePublish")
            .unwrap()
            .arguments[2] = "true".into()
    });
    altered(|g| {
        g.actions
            .iter_mut()
            .find(|a| !a.param_files.is_empty())
            .unwrap()
            .param_files[0]
            .arguments[0] = "wrong".into()
    });
    altered(|g| {
        g.actions
            .iter_mut()
            .find(|a| a.mnemonic == "Symlink")
            .unwrap()
            .action_key = "0".repeat(64)
    });
    altered(|g| g.actions[0].target_id = u32::MAX);
    altered(|g| g.actions[0].configuration_id = u32::MAX);
    altered(|g| g.actions[0].execution_platform = "different".into());
    altered(|g| g.artifacts[0].is_tree_artifact = !g.artifacts[0].is_tree_artifact);
    altered(|g| g.path_fragments[0].parent_id = g.path_fragments[0].id);
    altered(|g| g.artifacts[0].id = g.artifacts[1].id);
    altered(|g| g.dep_set_of_files[0].transitive_dep_set_ids = vec![g.dep_set_of_files[0].id]);
    altered(|g| {
        g.dep_set_of_files
            .iter_mut()
            .find(|r| r.direct_artifact_ids.len() > 1)
            .unwrap()
            .direct_artifact_ids
            .reverse()
    });
    altered(|g| {
        g.actions
            .iter_mut()
            .find(|a| a.output_ids.len() > 1)
            .unwrap()
            .output_ids
            .reverse()
    });
    altered(|g| g.actions[0] = g.actions[1].clone());
    altered(|g| {
        let old = g.configuration[0].id;
        g.configuration[0].id = u32::MAX;
        for a in &mut g.actions {
            if a.configuration_id == old {
                a.configuration_id = u32::MAX;
            }
        }
    });
    data.extend_from_slice(b"\x4a\x00");
    assert!(origin.verify(&data).is_err());
    Ok(())
}
