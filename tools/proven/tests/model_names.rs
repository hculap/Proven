//! Public record names must remain distinct from runtime-only types.
use proven::generation::{Project, Variant};
use std::fs;
use std::path::Path;

fn rename_models(input: &Path, output: &Path) {
    fs::create_dir(output).unwrap();
    for file in fs::read_dir(input).unwrap() {
        let file = file.unwrap();
        let target = output.join(file.file_name());
        if file.file_type().unwrap().is_dir() {
            rename_models(&file.path(), &target);
        } else {
            assert!(file.file_type().unwrap().is_file());
            let data = fs::read_to_string(file.path()).unwrap();
            fs::write(
                target,
                data.replace("Probe", "Response").replace("Detail", "Frame"),
            )
            .unwrap();
        }
    }
}

#[test]
fn http_types_do_not_shadow_public_models() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/echo");
    let dest = std::env::temp_dir().join(format!("proven-model-names-{}", std::process::id()));
    rename_models(&source, &dest);
    let project = Project::load(&dest, &dest).unwrap();
    for variant in [Variant::Production, Variant::Counts, Variant::Pressure] {
        let output = project.server(variant).unwrap();
        let main = std::str::from_utf8(&output.files[Path::new("app/src/main.rt")]).unwrap();
        for name in ["Frame", "Response"] {
            assert!(main.contains(&format!("pub struct {name} ")));
            assert!(main.contains(&format!("runtime::core::{name}")));
            assert!(
                !main
                    .lines()
                    .any(|s| s.starts_with("use runtime::core") && s.contains(name))
            );
        }
    }
    fs::remove_dir_all(dest).unwrap();
}
