use vergen::{Cargo, Emitter, Rustc};
use vergen_gitcl::Gitcl;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    Emitter::default()
        .add_instructions(&Cargo::builder().target_triple(true).build())?
        .add_instructions(&Rustc::builder().semver(true).build())?
        .add_instructions(&Gitcl::builder().sha(true).build())?
        .emit()?;
    Ok(())
}
