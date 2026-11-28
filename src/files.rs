use std::{fs::File, path::Path};

use anyhow::{Context, Result};

pub fn open(path: &Path) -> Result<File> {
    anyhow::ensure!(
        path.metadata()
            .with_context(|| format!("stat {}", path.display()))?
            .is_file(),
        "{} is not a regular file",
        path.display()
    );
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    Ok(file)
}

#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "dtbo",
    feature = "payload-pack",
    feature = "sdat",
    feature = "sparse"
))]
pub fn write(path: &Path, operation: impl FnOnce(&mut File) -> Result<()>) -> Result<()> {
    write_named(path, |output| operation(output.as_file_mut()))
}

#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "compression",
    feature = "dtb",
    feature = "dtbo",
    feature = "erofs",
    feature = "ext4",
    feature = "payload-pack",
    feature = "sdat",
    feature = "sparse"
))]
pub fn write_named(
    path: &Path,
    operation: impl FnOnce(&mut tempfile::NamedTempFile) -> Result<()>,
) -> Result<()> {
    match path.symlink_metadata() {
        Ok(_) => anyhow::bail!("{} already exists", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("stat {}", path.display())),
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary output in {}", parent.display()))?;
    operation(&mut temporary).with_context(|| format!("write {}", path.display()))?;
    temporary
        .persist_noclobber(path)
        .with_context(|| format!("publish {}", path.display()))?;
    Ok(())
}

#[cfg(any(
    feature = "avb",
    feature = "boot",
    feature = "dtb",
    feature = "dtbo",
    feature = "erofs",
    feature = "ext4",
    feature = "payload",
    feature = "super",
    feature = "ramdisk"
))]
pub fn directory(path: &Path, operation: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    builder
        .create(path)
        .with_context(|| format!("create {}", path.display()))?;
    if let Err(error) = operation(path) {
        if let Err(cleanup) = std::fs::remove_dir_all(path) {
            return Err(error.context(format!("cleanup of {} failed: {cleanup}", path.display())));
        }
        return Err(error);
    }
    Ok(())
}
