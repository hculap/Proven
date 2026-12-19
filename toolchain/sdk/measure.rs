//! Build operator utility. No command here installs or executes a staged binary.
use proven::integrity::{Manifest, Origin, digest, measure};
use std::{env, fs, io, path::Path};

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err(io::Error::other(
            "expected inventory|seal|verify ROOT OUT|ORIGIN_JSON|TRUSTED_SHA256",
        ));
    }
    let root = Path::new(&args[1]);
    match args[0].to_str() {
        Some("inventory") => {
            let inventory = measure(root)?;
            let bytes = serde_json::to_vec(&inventory)?;
            fs::write(&args[2], &bytes)?;
            println!("{} {}", digest(&bytes), inventory.len());
        }
        Some("seal") => {
            let origin: Origin = serde_json::from_slice(&fs::read(&args[2])?)?;
            let result = Manifest::from_staging(root, origin)?;
            let bytes = result.bytes()?;
            use std::io::Write;
            fs::File::create_new(root.join(proven::integrity::MANIFEST))?.write_all(&bytes)?;
            println!("{}", digest(&bytes));
        }
        Some("verify") => {
            let expected = args[2]
                .to_str()
                .ok_or_else(|| io::Error::other("expected UTF-8 digest"))?;
            let result = Manifest::verify(root, expected)?;
            println!("{} {}", result.origin.compiler_sha256, result.entries.len());
        }
        _ => return Err(io::Error::other("unknown measurement operation")),
    }
    Ok(())
}
