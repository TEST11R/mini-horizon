//! Private, create-only publication for locally selected report paths.
use anp_keys_aws_lc::files;
use mh_anp::TransportError;
use rustix::fs::{renameat_with, RenameFlags, CWD};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

pub struct Output {
    temporary: PathBuf,
    destination: PathBuf,
    file: File,
    parent: File,
    published: bool,
}

impl Output {
    pub fn prepare(path: &Path) -> Result<Self, TransportError> {
        let directory =
            files::open_private_dir(path.parent().ok_or(TransportError::Configuration)?)
                .map_err(|_| TransportError::Policy)?;
        let name = path.file_name().ok_or(TransportError::Configuration)?;
        if name.as_encoded_bytes().starts_with(b".") {
            return Err(TransportError::Configuration);
        }
        let destination = directory.join(name);
        if !matches!(destination.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(TransportError::Policy);
        }
        let parent = File::open(&directory).map_err(|_| TransportError::Io)?;
        let temporary = directory.join(format!(".mh-report-{}.part", std::process::id()));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| TransportError::Io)?;
        Ok(Self {
            temporary,
            destination,
            file,
            parent,
            published: false,
        })
    }

    pub fn publish(mut self, bytes: &[u8]) -> Result<(), TransportError> {
        self.file
            .write_all(bytes)
            .and_then(|_| self.file.sync_all())
            .map_err(|_| TransportError::Io)?;
        renameat_with(
            CWD,
            &self.temporary,
            CWD,
            &self.destination,
            RenameFlags::NOREPLACE,
        )
        .map_err(|_| TransportError::Io)?;
        self.published = true;
        self.parent.sync_all().map_err(|_| {
            eprintln!("report visible but directory sync failed; inspect before retry");
            TransportError::Io
        })
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}
