//! Reads what is new in all logs. The command line and the desktop app both use this, so
//! they can't disagree.

use crate::sources::SourceKind;
use crate::store::Store;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::SystemTime;

/// What Makowire can't know, however well it reads.
pub const GAPS: [&str; 3] = [
    "Logs deleted before Makowire read them. It only reads while running.",
    "Actions a tool never wrote to its log, or that someone removed from it.",
    "Chats in a browser or phone app, and work in cloud sessions.",
];

/// Size and time of each file when it was last read, so that reading again skips the rest.
pub type Seen = HashMap<PathBuf, (u64, SystemTime)>;

/// How many files are done, for another thread to show.
#[derive(Debug, Default)]
pub struct Progress {
    pub done: AtomicUsize,
    pub total: AtomicUsize,
}

/// Returns which tools have logs here, and what could not be read.
pub fn read_new(
    store: &mut Store,
    seen: &mut Seen,
    progress: &Progress,
) -> (Vec<SourceKind>, Vec<(SourceKind, String)>) {
    let home = std::env::home_dir();
    let (mut files, mut found, mut failed) = (vec![], vec![], vec![]);
    for kind in SourceKind::ALL {
        match kind.files(home.as_deref()) {
            Ok(more) => {
                found.push(kind);
                files.extend(more.into_iter().map(|f| (kind, f)));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                found.push(kind);
                failed.push((kind, format!("{} logs: {e}", kind.name())));
            }
        }
    }
    progress.done.store(0, Relaxed);
    progress.total.store(files.len(), Relaxed);
    for (kind, path) in files {
        // Taken before reading, so what is written meanwhile is noticed next time.
        let stamp = fs::metadata(&path).and_then(|m| Ok((m.len(), m.modified()?)));
        if !stamp.as_ref().is_ok_and(|s| seen.get(&path) == Some(s)) {
            match (store.import(kind, &path, home.as_deref()), stamp) {
                (Ok(()), Ok(stamp)) => {
                    seen.insert(path, stamp);
                }
                (Ok(()), Err(_)) => {}
                (Err(e), _) => failed.push((kind, format!("{}: {e}", path.display()))),
            }
        }
        progress.done.fetch_add(1, Relaxed);
    }
    (found, failed)
}
