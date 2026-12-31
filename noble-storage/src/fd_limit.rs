// Copyright 2026 InfiniteContext.com <blockchain@infinitecontext.com>
// SPDX-License-Identifier: Apache-2.0

//! File-descriptor budget for RocksDB.
//!
//! RocksDB keeps table files open. Service managers start processes with a low
//! soft limit (256 under launchd, 1 024 under systemd), and hitting it *while
//! opening* is worse than a plain failure: tables already written from the WAL
//! are not yet in the MANIFEST, so every failed open leaves orphan `.sst` files
//! behind. Two defences, both applied by
//! [`crate::RocksDbStorage::open_with_config`]: raise the soft limit, and cap
//! the tables RocksDB may hold open at half of whatever limit is in force.

/// Soft limit requested at open. It equals macOS `OPEN_MAX`, the highest value
/// `setrlimit` accepts on every macOS version.
#[cfg(unix)]
const TARGET_FD_LIMIT: u64 = 10_240;

/// Bounds for `max_open_files`.
const MIN_OPEN_TABLES: u64 = 64;
const MAX_OPEN_TABLES: u64 = 4_096;

/// Used when the process limit cannot be determined.
const DEFAULT_OPEN_TABLES: i32 = 512;

/// Raise the soft descriptor limit to `min(hard limit, 10 240)`.
///
/// Never lowers it. Returns the soft limit in force afterwards, or `None` if it
/// cannot be determined (or the platform has no such limit). Failure is logged
/// and not fatal: [`max_open_files_for`] adapts to the limit that remains.
#[cfg(unix)]
pub fn raise_fd_limit() -> Option<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid, writable `rlimit` for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) } != 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!(task = "storage", "cannot read the open-file limit: {err}");
        return None;
    }

    let current = lim.rlim_cur as u64;
    let target = TARGET_FD_LIMIT.min(lim.rlim_max as u64);
    if current >= target {
        return Some(current);
    }

    lim.rlim_cur = target as libc::rlim_t;
    // SAFETY: `lim` is a valid, initialised `rlimit` for the whole call.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lim) } != 0 {
        let err = std::io::Error::last_os_error();
        tracing::warn!(
            task = "storage",
            "cannot raise the open-file limit from {current} to {target}: {err}"
        );
        return Some(current);
    }
    Some(target)
}

/// Platforms without `RLIMIT_NOFILE`.
#[cfg(not(unix))]
pub fn raise_fd_limit() -> Option<u64> {
    None
}

/// `max_open_files` for a given descriptor limit: half of it, within 64..=4096.
/// The other half is left for sockets, the WAL and logs.
pub fn max_open_files_for(limit: Option<u64>) -> i32 {
    match limit {
        // The clamp keeps the value far below `i32::MAX`.
        Some(l) => (l / 2).clamp(MIN_OPEN_TABLES, MAX_OPEN_TABLES) as i32,
        None => DEFAULT_OPEN_TABLES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_open_files_is_half_the_limit_within_bounds() {
        assert_eq!(max_open_files_for(Some(0)), 64);
        assert_eq!(max_open_files_for(Some(100)), 64);
        assert_eq!(max_open_files_for(Some(256)), 128);
        assert_eq!(max_open_files_for(Some(1_024)), 512);
        assert_eq!(max_open_files_for(Some(10_240)), 4_096);
        assert_eq!(max_open_files_for(Some(u64::MAX)), 4_096);
        assert_eq!(max_open_files_for(None), 512);
    }
}
