use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Result;
use tokio::{fs, io::AsyncWriteExt};

pub fn skipped_interval(period: Duration) -> tokio::time::Interval {
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

pub fn create_dir_all(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)?;
    Ok(())
}

pub async fn create_file(path: &Path) -> Result<fs::File> {
    Ok(fs::File::create(path).await?)
}

pub async fn write(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    let mut file = create_file(path).await?;
    file.write_all(contents.as_ref()).await?;
    file.flush().await?;
    Ok(())
}

pub async fn atomic_write(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    let temporary = temporary_path(path);
    write(&temporary, contents).await?;
    #[cfg(unix)]
    fs::rename(&temporary, path).await?;
    #[cfg(windows)]
    replace_file(&temporary, path)?;
    Ok(())
}

pub fn open_log(path: &Path) -> Result<std::fs::File> {
    Ok(std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?)
}

fn temporary_path(path: &Path) -> PathBuf {
    path.with_extension("tmp")
}
