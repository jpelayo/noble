// Copyright 2026 InfiniteContext.com <blockchain@infinitecontext.com>
// SPDX-License-Identifier: Apache-2.0

//! Regression test for the "Too many open files" boot loop: a RocksDB open that
//! runs out of descriptors while flushing the WAL orphans `.sst` files.
//!
//! This file holds a SINGLE test on purpose. It changes the descriptor limit of
//! the whole process, so nothing else may run beside it.

#![cfg(unix)]

use std::collections::BTreeSet;
use std::path::Path;

use noble_storage::{RocksDbStorage, ALL_CF_NAMES};
use rocksdb::{ColumnFamilyDescriptor, Options, DB};

/// Column families without a merge operator, so plain options can open them.
const CFS: [&str; 8] = [
    "blocks",
    "tx_index",
    "chain_state",
    "validator_state",
    "utxo_set",
    "undo_data",
    "bans",
    "peer_memory",
];
const TABLES_PER_CF: u32 = 25;

fn get_limit() -> libc::rlimit {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) },
        0
    );
    lim
}

fn set_limit(lim: &libc::rlimit) {
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, lim) },
        0,
        "setrlimit: {}",
        std::io::Error::last_os_error()
    );
}

/// Open with plain RocksDB options and compaction off. `max_open_files = -1` is
/// what the node used before the fix.
fn open_plain(dir: &Path, max_open_files: i32) -> Result<DB, rocksdb::Error> {
    let mut db_opts = Options::default();
    db_opts.create_if_missing(true);
    db_opts.create_missing_column_families(true);
    db_opts.set_max_open_files(max_open_files);
    let cfs = ALL_CF_NAMES.iter().map(|name| {
        let mut o = Options::default();
        o.set_disable_auto_compactions(true);
        ColumnFamilyDescriptor::new(*name, o)
    });
    DB::open_cf_descriptors(&db_opts, dir, cfs)
}

/// 200 live tables, plus one unflushed WAL record per column family.
fn build(dir: &Path) {
    let db = open_plain(dir, -1).unwrap();
    for i in 0..=TABLES_PER_CF {
        for name in CFS {
            let cf = db.cf_handle(name).unwrap();
            db.put_cf(cf, i.to_be_bytes(), b"value").unwrap();
            if i < TABLES_PER_CF {
                db.flush_cf(cf).unwrap();
            }
        }
    }
}

fn assert_data_intact(dir: &Path) {
    let db = open_plain(dir, 32).unwrap();
    for name in CFS {
        let cf = db.cf_handle(name).unwrap();
        for i in 0..=TABLES_PER_CF {
            assert_eq!(
                db.get_cf(cf, i.to_be_bytes()).unwrap().as_deref(),
                Some(&b"value"[..]),
                "{name}/{i} lost"
            );
        }
    }
}

fn sst_files(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".sst"))
        .collect()
}

/// Raise the soft limit step by step until the pre-fix open fails *after*
/// writing tables. Lower limits fail earlier, reading the MANIFEST, and leave
/// nothing behind. Returns that limit and the orphans.
fn reproduce_bug(dir: &Path, original: &libc::rlimit) -> (libc::rlim_t, BTreeSet<String>) {
    let live = sst_files(dir);
    assert_eq!(live.len(), CFS.len() * TABLES_PER_CF as usize);

    for soft in (200..400).step_by(2) {
        set_limit(&libc::rlimit {
            rlim_cur: soft,
            rlim_max: original.rlim_max,
        });
        let result = open_plain(dir, -1).map(drop);
        set_limit(original);

        let err = match result {
            Ok(()) => panic!("opened at limit {soft} without ever orphaning a table"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("Too many open files"), "unexpected: {err}");

        let orphans: BTreeSet<String> = sst_files(dir).difference(&live).cloned().collect();
        if !orphans.is_empty() {
            return (soft, orphans);
        }
    }
    panic!("the bug was not reproduced at any limit");
}

#[test]
fn open_survives_low_fd_limit_and_removes_orphans() {
    let original = get_limit();
    let tmp = tempfile::tempdir().unwrap();
    let raisable = tmp.path().join("raisable");
    let pinned = tmp.path().join("pinned");
    build(&raisable);
    build(&pinned);

    // 1) The soft limit can be raised (launchd, systemd): the open raises it.
    let (soft, orphans) = reproduce_bug(&raisable, &original);
    set_limit(&libc::rlimit {
        rlim_cur: soft,
        rlim_max: original.rlim_max,
    });
    drop(RocksDbStorage::open(&raisable).expect("open after raising the limit"));
    let expected = original.rlim_max.min(10_240);
    assert_eq!(get_limit().rlim_cur, expected, "soft limit not raised");
    assert!(sst_files(&raisable).is_disjoint(&orphans), "orphans remain");
    assert_data_intact(&raisable);
    set_limit(&original);

    // 2) The limit cannot be raised: `max_open_files` alone must be enough.
    // Lowering the hard limit is irreversible, so this goes last.
    let (soft, orphans) = reproduce_bug(&pinned, &original);
    set_limit(&libc::rlimit {
        rlim_cur: soft,
        rlim_max: soft,
    });
    drop(RocksDbStorage::open(&pinned).expect("open with the limit pinned"));
    assert_eq!(get_limit().rlim_cur, soft);
    assert!(sst_files(&pinned).is_disjoint(&orphans), "orphans remain");
    assert_data_intact(&pinned);
}
