//! The homedrive server entry point.
//!
//! ```text
//! hd-server [serve]      Run the server (the container's command); it
//!                        refuses to start unless HD_DATA_DIR is a store
//! hd-server init         Make HD_DATA_DIR a new, empty store (it must be
//!                        empty; this never adopts an existing tree)
//! hd-server healthcheck  Exit 0 when the local server answers /healthz
//! hd-server version      Print the version
//!
//! While the server runs (through its admin socket):
//! hd-server import --user U --dest PATH [--absent] < FILE
//!                        Store standard input as a new version of PATH
//! hd-server import-tree --user U --src DIR [--dest PATH] [--versions DIR]
//!                        [--only-missing] [--hash-cache FILE]
//!                        Load a plain directory tree, with old versions
//!                        named <file>.v<unix seconds> from --versions;
//!                        prints "sha256 size path" for each file.
//!                        --only-missing leaves paths the drive has alone
//!                        without reading them
//! hd-server prune --user U --dir PATH --match GLOB --older-than-days N [--keep N]
//!                        Move files directly in PATH whose names match
//!                        GLOB (* for any characters) to the trash once
//!                        both their stored and modification times are N
//!                        days old, always keeping the newest N (7)
//! hd-server verify-tree --user U --src DIR [--dest PATH] [--accept-skipped]
//!                        [--quick] [--hash-cache FILE] [--jobs N]
//!                        [--accepted FILE]
//!                        Check every file under DIR is stored, byte for
//!                        byte; exits 1 on any difference, and on any file
//!                        skipped (not stored at all) unless
//!                        --accept-skipped says the listed ones may go.
//!                        --quick compares sizes only, without reading
//!                        --hash-cache reuses hashes of files unchanged
//!                        since an earlier run, and hashes the rest with
//!                        --jobs N threads (default: up to 4).
//!                        --accepted FILE lists
//!                        reviewed differences, "<sha256>  <path>" lines:
//!                        a missing or different file is accepted while
//!                        its source still has exactly that content
//!
//! Maintenance (through the socket if the server runs, else directly):
//! hd-server fsck [--deep [--all-files]] [--jobs=N] [--repair-tail]
//!                        Check that every version can be read back;
//!                        --deep reads and hashes every chunk once, and
//!                        recomputes the file hash of every current
//!                        version (--all-files: of older and trashed
//!                        versions too, which reads far more of a store
//!                        whose files have many versions); --jobs=N reads
//!                        with N threads (default: up to 4); exits 1 on
//!                        any problem. --repair-tail sets a damaged final
//!                        journal record aside in quarantine.
//! hd-server gc [--dry-run]
//!                        Collect unreferenced objects (48 h grace, 7 day
//!                        hold in gc-trash/)
//! hd-server scrub        Re-verify every object and metadata file;
//!                        quarantine damage
//! hd-server repair [--from DIR]...
//!                        Replace every missing, damaged or unreadable
//!                        object with a verified copy from another copy of
//!                        the store (a mounted backup) or from quarantine;
//!                        exits 1 if any version is still damaged
//! hd-server checkpoint   Write a metadata snapshot now
//!
//! Backups and restores:
//! hd-server restore-tree --user U --to DIR [--path P] [--manifest FILE]
//!                        Write U's current files (under P) to DIR as plain
//!                        files, each verified, and a sha256sum manifest
//!                        (default DIR.sha256). Runs on a store the server
//!                        is not using: a backup extracted with borg, or
//!                        with the server stopped
//! hd-server restore-drill --to DIR [--sample N --seed HEX]
//!                        On a store extracted from a backup: read every
//!                        version back (fsck --deep) and restore every
//!                        drive to DIR/<user>/ with DIR/<user>.sha256;
//!                        prints the time the backup was taken; exits 1
//!                        on any problem. With --sample, the light drill:
//!                        restore only N files the seed picks, each
//!                        verified, from a partial copy
//! hd-server drill-plan --sample N --seed HEX
//!                        On a partial copy of a store: the objects the
//!                        light drill's sample still needs (NEED lines,
//!                        paths relative to the store), and its size
//! hd-server drill-compare --user U --taken-ms T [--sample] < MANIFEST
//!                        (running server) Check a restored backup's
//!                        manifest against the live drive: every file the
//!                        drive had at T is in it, and nothing unknown is;
//!                        with --sample, only the second; exits 1 otherwise
//! hd-server report-backup --kind K (--ok | --failed) [--message TEXT]
//!                        (running server) Record a backup or drill run;
//!                        failures reach the admins, and so does a backup
//!                        gone quiet (drills are run by hand, so not those)
//! ```
//!
//! Configuration comes from the environment; see `hd_server::config`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use hd_api::{J, s};
use hd_common::{Error, Result};
use hd_server::config::Config;
use hd_server::hashcache::HashCache;
use hd_server::{App, admin};

fn serve() -> Result<()> {
    // As PID 1 in a container an unhandled SIGTERM is ignored, so `podman
    // stop` would wait and then SIGKILL. The signals are blocked before any
    // thread starts, and one thread takes them and exits. Every write the
    // server acknowledges is already durable, so stopping needs no flush.
    let signals = hd_sys::posix::TerminationSignals::new()?;
    signals.block()?;
    let config = Config::from_env()?;
    let listen = config.listen;
    let app = Arc::new(App::open(config)?);
    eprintln!("hd-server: opened store {} at {}", app.store.id(), app.store.root().display());
    hd_server::maintenance::start(&app)?;
    hd_server::admin::start(&app)?;
    hd_server::export::start(&app)?;
    std::thread::Builder::new()
        .name("signals".to_owned())
        .stack_size(64 * 1024)
        .spawn(move || {
            if let Ok(sig) = signals.wait() {
                eprintln!("hd-server: signal {sig}; stopping");
                std::process::exit(0);
            }
        })
        .map_err(|e| Error::new(format!("cannot start the signal thread: {e}")))?;
    let listener = TcpListener::bind(listen)
        .map_err(|e| Error::new(format!("cannot listen on {listen}: {e}")))?;
    eprintln!("hd-server {} listening on {listen}", hd_common::VERSION);
    hd_http::serve(&listener, &app);
    Ok(())
}

fn open_for_maintenance(repair_tail: bool) -> Result<hd_store::Store> {
    let config = Config::from_env()?;
    let mut options = hd_store::StoreOptions { min_free: config.min_free, ..Default::default() };
    options.meta.repair_tail = repair_tail;
    let store = hd_store::Store::open(&config.data_dir, &options)?;
    let r = store.recovery();
    println!(
        "opened store {}: {} journal record(s) replayed, {} torn byte(s) and {} repaired byte(s) \
         set aside, {} bad snapshot(s)",
        store.id(),
        r.records_replayed,
        r.torn_bytes,
        r.repaired_bytes,
        r.bad_snapshots.len()
    );
    Ok(store)
}

fn flags(allowed: &[&str]) -> Result<Vec<String>> {
    let given: Vec<String> = std::env::args().skip(2).collect();
    for f in &given {
        if !allowed.contains(&f.as_str()) {
            return Err(Error::new(format!("unknown option {f}")));
        }
    }
    Ok(given)
}

/// Rejects any unknown CLI option or missing value so typos on protective
/// flags (such as `--kepp` instead of `--keep`) never silently fall back to
/// defaults.
fn check_options(value_flags: &[&str], bool_flags: &[&str]) -> Result<()> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_flags.contains(&a) {
            if i + 1 >= args.len() {
                return Err(Error::new(format!("{a} needs a value")));
            }
            i += 2;
        } else if bool_flags.contains(&a) {
            i += 1;
        } else {
            return Err(Error::new(format!("unknown option {a}")));
        }
    }
    Ok(())
}

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn has_flag(name: &str, value_flags: &[&str]) -> bool {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == name {
            return true;
        }
        i += if value_flags.contains(&a) { 2 } else { 1 };
    }
    false
}

fn required(name: &str) -> Result<String> {
    arg(name).ok_or_else(|| Error::new(format!("{name} is required")))
}

fn import() -> Result<()> {
    let values = &["--user", "--dest"];
    check_options(values, &["--absent"])?;
    let config = Config::from_env()?;
    let absent = has_flag("--absent", values);
    let req = J::O(vec![
        ("cmd", s("import")),
        ("user", s(required("--user")?)),
        ("path", s(required("--dest")?.trim_matches('/'))),
        ("absent", J::Bool(absent)),
    ]);
    let mut stdin = std::io::stdin().lock();
    let v = admin::call(&config.data_dir, &req, Some(&mut stdin))?;
    println!(
        "stored {} as version {}{}",
        hd_api::get_str(&v, "path")?,
        hd_api::get_u64(&v, "version")?,
        if hd_api::get_bool(&v, "unchanged")? { " (unchanged)" } else { "" }
    );
    Ok(())
}

fn prune() -> Result<()> {
    check_options(&["--user", "--dir", "--match", "--older-than-days", "--keep"], &[])?;
    let config = Config::from_env()?;
    let number = |name: &str| -> Result<u64> {
        required(name)?.parse().map_err(|_| Error::new(format!("{name} must be a whole number")))
    };
    let req = J::O(vec![
        ("cmd", s("prune")),
        ("user", s(required("--user")?)),
        ("dir", s(required("--dir")?)),
        ("pattern", s(required("--match")?)),
        ("older_than_days", J::U(number("--older-than-days")?)),
        ("keep", J::U(arg("--keep").map_or(Ok(7), |_| number("--keep"))?)),
    ]);
    let v = admin::call(&config.data_dir, &req, None)?;
    let trashed = hd_api::get_array(&v, "trashed")?;
    for p in trashed {
        println!("TRASHED {}", p.as_str().unwrap_or(""));
    }
    println!("{} file(s) moved to the trash", trashed.len());
    Ok(())
}

fn import_tree() -> Result<()> {
    let values = &["--user", "--src", "--dest", "--versions", "--hash-cache"];
    check_options(values, &["--only-missing"])?;
    let config = Config::from_env()?;
    let user = required("--user")?;
    let src = std::path::PathBuf::from(required("--src")?);
    let dest = arg("--dest").unwrap_or_default().trim_matches('/').to_owned();
    let versions = arg("--versions").map(std::path::PathBuf::from);
    let only_missing = has_flag("--only-missing", values);
    let mut out = std::io::stdout().lock();
    let mut cache = arg("--hash-cache").map(|p| HashCache::open(Path::new(&p), &src));
    let options =
        admin::TreeOptions { versions: versions.as_deref(), only_missing, cache: cache.as_mut() };
    let result = admin::import_tree(&config.data_dir, &user, &src, &dest, options, &mut out);
    let saved = cache.as_mut().map_or(Ok(()), HashCache::save);
    let r = result?;
    saved?;
    if let Some(c) = &cache {
        eprintln!("{} hash(es) from the cache, {} read afresh", c.reused, c.hashed);
        eprintln!("{}", c.describe());
    }
    eprintln!(
        "imported {} file(s) and {} old version(s); {} already stored; {} skipped",
        r.imported,
        r.versions,
        r.unchanged,
        r.skipped.len()
    );
    if only_missing {
        eprintln!("{} already in the drive, left alone without being compared", r.present);
    }
    for p in &r.skipped {
        eprintln!("SKIPPED {p} (not a regular file, or not a valid name)");
    }
    for p in &r.changed_here {
        eprintln!(
            "CHANGED-HERE {p} (changed through homedrive since it was imported; left as it is, \
             and verify-tree will list it)"
        );
    }
    Ok(())
}

/// The reviewed differences `verify-tree --accepted FILE` reads: lines of
/// `<sha256>  <path>` (the `sha256sum` format) naming a source file by its
/// path under `--src` and the SHA-256 of the content that was reviewed.
fn read_accepted(file: &Path) -> Result<BTreeMap<String, [u8; 32]>> {
    let text = hd_common::fsio::read_text(file, 64 << 20)?
        .ok_or_else(|| Error::new(format!("--accepted: {} does not exist", file.display())))?;
    let mut out = BTreeMap::new();
    for (sha, path) in hd_store::restore::parse_manifest(&text)? {
        if out.insert(path, sha).is_some_and(|before| before != sha) {
            return Err(Error::new("--accepted names a path twice with different hashes"));
        }
    }
    Ok(out)
}

fn verify_tree() -> Result<()> {
    let values = &["--user", "--src", "--dest", "--accepted", "--jobs", "--hash-cache"];
    check_options(values, &["--quick", "--accept-skipped"])?;
    let config = Config::from_env()?;
    let user = required("--user")?;
    let src = std::path::PathBuf::from(required("--src")?);
    let dest = arg("--dest").unwrap_or_default().trim_matches('/').to_owned();
    let quick = has_flag("--quick", values);
    let accepted_file = arg("--accepted");
    let accepted = match &accepted_file {
        None => BTreeMap::new(),
        Some(p) => read_accepted(Path::new(p))?,
    };
    let jobs = match arg("--jobs") {
        None => hd_store::fsck::default_jobs(),
        Some(n) => n
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=hd_server::hashcache::MAX_JOBS).contains(n))
            .ok_or_else(|| {
                Error::new(format!("--jobs takes 1 to {}", hd_server::hashcache::MAX_JOBS))
            })?,
    };
    let mut cache =
        arg("--hash-cache").map(|p| HashCache::open(Path::new(&p), &src).with_jobs(jobs));
    let result = admin::verify_tree_accepting(
        &config.data_dir,
        &user,
        &src,
        &dest,
        quick,
        cache.as_mut(),
        &accepted,
    );
    let saved = cache.as_mut().map_or(Ok(()), HashCache::save);
    let r = result?;
    saved?;
    if let Some(c) = &cache {
        println!("{} hash(es) from the cache, {} read afresh", c.reused, c.hashed);
        println!("{}", c.describe());
    }
    let changed: std::collections::HashSet<&String> = r.changed_since_review.iter().collect();
    let note = |p: &String| if changed.contains(p) { " (reviewed, but changed since)" } else { "" };
    for p in &r.missing {
        println!("MISSING {p}{}", note(p));
    }
    for p in &r.mismatched {
        println!("DIFFERENT {p}{}", note(p));
    }
    for p in &r.skipped {
        println!("SKIPPED {p}");
    }
    println!(
        "{} file(s) checked{}: {} missing, {} different, {} skipped{}",
        r.checked,
        if quick { " by size only" } else { "" },
        r.missing.len(),
        r.mismatched.len(),
        r.skipped.len(),
        if accepted_file.is_some() {
            format!("; {} reviewed difference(s) accepted", r.accepted)
        } else {
            String::new()
        }
    );
    let accept = has_flag("--accept-skipped", values);
    if r.is_clean() || (accept && r.is_clean_accepting_skipped()) {
        Ok(())
    } else if r.is_clean_accepting_skipped() {
        Err(Error::new(
            "some files were skipped and exist only in the source; rename or copy them so they \
             can be stored, or rerun with --accept-skipped once you have saved them elsewhere",
        ))
    } else {
        Err(Error::new("the tree is not fully stored"))
    }
}

/// Runs a maintenance command through the running server, if there is
/// one; `None` means no server answered.
fn via_socket(req: &J) -> Result<Option<hd_common::json::Value>> {
    let config = Config::from_env()?;
    if !admin::server_running(&config.data_dir) {
        return Ok(None);
    }
    admin::call(&config.data_dir, req, None).map(Some)
}

/// `fsck`'s options: the fixed flags, and `--jobs=N` for the threads.
fn fsck_options() -> Result<(Vec<String>, Option<usize>)> {
    let mut given = Vec::new();
    let mut jobs = None;
    for f in std::env::args().skip(2) {
        if let Some(n) = f.strip_prefix("--jobs=") {
            let n = n.parse::<usize>().ok().filter(|n| (1..=hd_store::fsck::MAX_JOBS).contains(n));
            jobs = Some(n.ok_or_else(|| {
                Error::new(format!("--jobs takes 1 to {}", hd_store::fsck::MAX_JOBS))
            })?);
        } else if ["--deep", "--repair-tail", "--all-files"].contains(&f.as_str()) {
            given.push(f);
        } else {
            return Err(Error::new(format!("unknown option {f}")));
        }
    }
    Ok((given, jobs))
}

fn fsck() -> Result<()> {
    let (given, jobs) = fsck_options()?;
    let has = |flag: &str| given.iter().any(|f| f == flag);
    let deep = has("--deep");
    // A deep check recomputes every version's file hash only when asked
    // to with --all-files; the current versions' always.
    let all_files = has("--all-files");
    if all_files && !deep {
        return Err(Error::new("--all-files needs --deep"));
    }
    if !has("--repair-tail") {
        let mut req =
            vec![("cmd", s("fsck")), ("deep", J::Bool(deep)), ("all_files", J::Bool(all_files))];
        if let Some(n) = jobs {
            req.push(("jobs", J::U(n as u64)));
        }
        if let Some(v) = via_socket(&J::O(req))? {
            let problems = hd_api::get_array(&v, "problems")?;
            for p in problems {
                println!("PROBLEM {}", p.as_str().unwrap_or(""));
            }
            println!(
                "{} version(s), {} manifest(s), {} chunk reference(s) checked{}",
                hd_api::get_u64(&v, "versions")?,
                hd_api::get_u64(&v, "manifests")?,
                hd_api::get_u64(&v, "chunks")?,
                depth(deep, all_files)
            );
            return if problems.is_empty() {
                println!("clean");
                Ok(())
            } else {
                Err(Error::new(format!("{} damaged version(s)", problems.len())))
            };
        }
    }
    let store = open_for_maintenance(has("--repair-tail"))?;
    let mut options = hd_store::fsck::FsckOptions { deep, all_files, jobs: 1 };
    options.jobs = jobs.unwrap_or_else(|| if deep { hd_store::fsck::default_jobs() } else { 1 });
    let report = store.fsck_with(&options)?;
    println!(
        "{} version(s), {} manifest(s), {} chunk reference(s) checked{}",
        report.versions,
        report.manifests,
        report.chunks,
        depth(deep, all_files)
    );
    for p in &report.problems {
        println!("PROBLEM {p}");
    }
    if report.is_clean() {
        println!("clean");
        Ok(())
    } else {
        Err(Error::new(format!("{} damaged version(s)", report.problems.len())))
    }
}

fn depth(deep: bool, all_files: bool) -> &'static str {
    match (deep, all_files) {
        (false, _) => "",
        (true, false) => " (deep: every chunk, current versions' file hashes)",
        (true, true) => " (deep: every chunk and every version's file hash)",
    }
}

fn gc() -> Result<()> {
    let given = flags(&["--dry-run"])?;
    if let Some(v) = via_socket(&J::O(vec![
        ("cmd", s("gc")),
        ("dry_run", J::Bool(given.iter().any(|f| f == "--dry-run"))),
    ]))? {
        println!("{}", hd_api::get_str(&v, "report")?);
        return Ok(());
    }
    let store = open_for_maintenance(false)?;
    let options = hd_store::gc::GcOptions {
        dry_run: given.iter().any(|f| f == "--dry-run"),
        ..Default::default()
    };
    let r = store.collect_garbage(hd_common::timefmt::unix_ms(), &options)?;
    println!(
        "{}live {}, young {}, moved to gc-trash {} ({} bytes), deleted {} ({} bytes), restored {}",
        if options.dry_run { "[dry run] " } else { "" },
        r.live,
        r.young,
        r.moved,
        r.moved_bytes,
        r.deleted,
        r.deleted_bytes,
        r.restored
    );
    Ok(())
}

fn scrub() -> Result<()> {
    flags(&[])?;
    if let Some(v) = via_socket(&J::O(vec![("cmd", s("scrub"))]))? {
        let q = hd_api::get_u64(&v, "quarantined")?;
        println!("{} object(s) verified, {q} quarantined", hd_api::get_u64(&v, "checked")?);
        return if q == 0 {
            Ok(())
        } else {
            Err(Error::new("damaged objects were found; run fsck"))
        };
    }
    let store = open_for_maintenance(false)?;
    let r = store.scrub(0, &std::sync::atomic::AtomicBool::new(false))?;
    println!("{} object(s), {} bytes verified", r.checked, r.bytes);
    for (kind, id) in &r.quarantined {
        println!("QUARANTINED {} {id}", kind.name());
    }
    for f in &r.failed {
        println!("UNREADABLE {f}");
    }
    for m in &r.metadata_damaged {
        println!("METADATA REPAIRED {m}");
    }
    if r.quarantined.is_empty() && r.failed.is_empty() {
        Ok(())
    } else {
        Err(Error::new("damaged objects were found; run fsck to see which files they affect"))
    }
}

fn repair() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let mut sources = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match (a.as_str(), it.next()) {
            ("--from", Some(dir)) => sources.push(std::path::PathBuf::from(dir)),
            _ => return Err(Error::new("usage: hd-server repair [--from DIR]...")),
        }
    }
    let still: Vec<String> = if let Some(v) = via_socket(&J::O(vec![
        ("cmd", s("repair")),
        ("from", J::A(sources.iter().map(|p| s(p.display().to_string())).collect())),
    ]))? {
        println!(
            "{} version(s) checked, {} object(s) restored",
            hd_api::get_u64(&v, "versions")?,
            hd_api::get_u64(&v, "restored")?
        );
        hd_api::get_array(&v, "still_damaged")?
            .iter()
            .map(|p| p.as_str().unwrap_or("").to_owned())
            .collect()
    } else {
        let store = open_for_maintenance(false)?;
        let r = store.repair_from(&sources)?;
        println!("{} version(s) checked, {} object(s) restored", r.versions, r.restored);
        r.still_damaged
    };
    for p in &still {
        println!("STILL DAMAGED {p}");
    }
    if still.is_empty() {
        println!("every version reads back intact");
        Ok(())
    } else {
        Err(Error::new(format!(
            "{} version(s) have no good copy in the sources given",
            still.len()
        )))
    }
}

fn restore_tree() -> Result<()> {
    let user = required("--user")?;
    let to = std::path::PathBuf::from(required("--to")?);
    let path = arg("--path").unwrap_or_default().trim_matches('/').to_owned();
    let manifest = arg("--manifest").map_or_else(
        || {
            let mut m = to.clone().into_os_string();
            m.push(".sha256");
            std::path::PathBuf::from(m)
        },
        std::path::PathBuf::from,
    );
    let store = open_for_maintenance(false)?;
    let r = hd_server::drill::restore_tree(&store, &user, &path, &to, &manifest)?;
    println!(
        "restored {} file(s), {} bytes, to {}; check them anywhere with: sha256sum -c {}",
        r.files,
        r.bytes,
        to.display(),
        manifest.display()
    );
    Ok(())
}

/// The light drill's sample: how many files, and the seed that picks them.
fn drill_sample_args() -> Result<Option<(usize, Vec<u8>)>> {
    let Some(n) = arg("--sample") else { return Ok(None) };
    let n: usize = n
        .parse()
        .ok()
        .filter(|n| (1..=10_000).contains(n))
        .ok_or_else(|| Error::new("--sample is a number of files, 1-10000"))?;
    let seed = hd_common::buf::hex_decode(&required("--seed")?)
        .filter(|s| (16..=64).contains(&s.len()))
        .ok_or_else(|| Error::new("--seed is 16-64 random bytes in hex"))?;
    Ok(Some((n, seed)))
}

/// For the light drill, on a partial copy of a store: the objects the
/// sampled files still need, one `NEED <path>` line each (paths relative
/// to the store), and the sample's size. Run again after extracting them
/// until there are none.
fn drill_plan() -> Result<()> {
    let (n, seed) = drill_sample_args()?.ok_or_else(|| Error::new("--sample is required"))?;
    let store = open_for_maintenance(false)?;
    let chosen = hd_server::drill::sample(&store, &seed, n)?;
    let (needed, bytes) = hd_server::drill::sample_needs(&store, &chosen)?;
    for p in &needed {
        println!("NEED {p}");
    }
    println!("SAMPLE_FILES {}", chosen.len());
    println!("SAMPLE_BYTES {bytes}");
    Ok(())
}

fn restore_drill() -> Result<()> {
    let to = std::path::PathBuf::from(required("--to")?);
    let sample = drill_sample_args()?;
    let store = open_for_maintenance(false)?;
    let r = match &sample {
        Some((n, seed)) => hd_server::drill::drill_sample(&store, &to, seed, *n)?,
        None => hd_server::drill::drill(&store, &to)?,
    };
    for p in &r.problems {
        println!("PROBLEM {p}");
    }
    for (user, files, bytes) in &r.users {
        println!("USER {user} {files} {bytes}");
    }
    println!("TAKEN_MS {}", r.taken_ms);
    println!("{}", hd_server::drill::summary(&r));
    if r.problems.is_empty() {
        Ok(())
    } else {
        Err(Error::new(format!("{} problem(s) in the backup", r.problems.len())))
    }
}

fn drill_compare() -> Result<()> {
    let config = Config::from_env()?;
    let user = required("--user")?;
    let taken_ms: i64 = required("--taken-ms")?
        .parse()
        .map_err(|_| Error::new("--taken-ms is a time in Unix milliseconds"))?;
    let sample = std::env::args().any(|a| a == "--sample");
    let req = J::O(vec![
        ("cmd", s("drill-compare")),
        ("user", s(&*user)),
        ("taken_ms", J::I(taken_ms)),
        ("sample", J::Bool(sample)),
    ]);
    let mut stdin = std::io::stdin().lock();
    let v = admin::call(&config.data_dir, &req, Some(&mut stdin))?;
    let missing = hd_api::get_array(&v, "missing")?;
    let unknown = hd_api::get_array(&v, "unknown")?;
    for p in missing {
        println!("MISSING {}", p.as_str().unwrap_or(""));
    }
    for p in unknown {
        println!("UNKNOWN {}", p.as_str().unwrap_or(""));
    }
    println!(
        "{user}: {} file(s) in the backup; {} the drive had are missing, {} unknown",
        hd_api::get_u64(&v, "files")?,
        missing.len(),
        unknown.len()
    );
    if missing.is_empty() && unknown.is_empty() {
        Ok(())
    } else {
        Err(Error::new(format!("{user}'s backup does not match the drive")))
    }
}

fn report_backup() -> Result<()> {
    let config = Config::from_env()?;
    let good = std::env::args().any(|a| a == "--ok");
    let failed = std::env::args().any(|a| a == "--failed");
    if good == failed {
        return Err(Error::new("give one of --ok and --failed"));
    }
    let req = J::O(vec![
        ("cmd", s("report")),
        ("kind", s(required("--kind")?)),
        ("ok", J::Bool(good)),
        ("message", s(arg("--message").unwrap_or_default())),
    ]);
    admin::call(&config.data_dir, &req, None)?;
    Ok(())
}

fn checkpoint() -> Result<()> {
    flags(&[])?;
    if let Some(v) = via_socket(&J::O(vec![("cmd", s("checkpoint"))]))? {
        println!("snapshot {} written", hd_api::get_u64(&v, "seq")?);
        return Ok(());
    }
    let store = open_for_maintenance(false)?;
    println!("snapshot {} written", store.checkpoint()?);
    Ok(())
}

fn init() -> Result<()> {
    let config = Config::from_env()?;
    if hd_store::is_store(&config.data_dir) {
        return Err(Error::new(format!(
            "{} is already a store; nothing was changed",
            config.data_dir.display()
        )));
    }
    let id = hd_store::Store::init(&config.data_dir)?;
    eprintln!("hd-server: created store {id} at {}", config.data_dir.display());
    Ok(())
}

/// GET /healthz on the configured listener (loopback for a wildcard).
fn healthcheck() -> Result<()> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
    use std::time::Duration;
    let config = Config::from_env()?;
    let mut addr = config.listen;
    if addr.ip().is_unspecified() {
        addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    let mut head = [0_u8; 12];
    stream.read_exact(&mut head)?;
    if &head == b"HTTP/1.1 200" { Ok(()) } else { Err(Error::new("unhealthy")) }
}

fn main() -> ExitCode {
    let command = std::env::args().nth(1).unwrap_or_else(|| "serve".to_owned());
    let result = match command.as_str() {
        "serve" => serve(),
        "init" => init(),
        "import" => import(),
        "import-tree" => import_tree(),
        "prune" => prune(),
        "verify-tree" => verify_tree(),
        "fsck" => fsck(),
        "gc" => gc(),
        "scrub" => scrub(),
        "repair" => repair(),
        "checkpoint" => checkpoint(),
        "restore-tree" => restore_tree(),
        "restore-drill" => restore_drill(),
        "drill-plan" => drill_plan(),
        "drill-compare" => drill_compare(),
        "report-backup" => report_backup(),
        "healthcheck" => healthcheck(),
        "version" | "--version" => {
            println!("hd-server {}", hd_common::VERSION);
            Ok(())
        }
        _ => Err(Error::new(
            "usage: hd-server [serve|init|import|import-tree|prune|verify-tree|fsck|gc|scrub|repair|checkpoint|restore-tree|restore-drill|drill-plan|drill-compare|report-backup|healthcheck|version]",
        )),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hd-server: {e}");
            ExitCode::FAILURE
        }
    }
}
