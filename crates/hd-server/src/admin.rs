//! The admin socket, `<data>/admin.sock` (mode 0600), for commands run in
//! the container with `podman exec` while the server is running.
//!
//! A request is one JSON line. `import` then sends the file's bytes until
//! it shuts down its write side. The answer is one JSON line.
//!
//! | `cmd` | Fields | Does |
//! |---|---|---|
//! | `import` | `user`, `path`, `absent`, `mtime_ms`, `created_ms` | Stores the bytes as a new version |
//! | `stat` | `user`, `path` | The current version's size and SHA-256 |
//! | `prune` | `user`, `dir`, `pattern`, `older_than_days`, `keep` | Moves old dated backups to the trash |
//! | `checkpoint` | | Writes a metadata snapshot (before a backup) |
//! | `fsck` | `deep`, `all_files`, `jobs` | Checks every version can be read back |
//! | `gc` | `dry_run` | One garbage collection |
//! | `scrub` | | Re-verifies every object |
//! | `report` | `kind`, `ok`, `message` | Records a backup or drill run (see `backups`) |
//! | `drill-compare` | `user`, `taken_ms`; then the manifest as the body | Checks a restored backup's file list against the drive |
//!
//! The client half (`call`, `import_tree`, `verify_tree`) is what the
//! `hd-server` subcommands use.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use hd_api::{J, s};
use hd_common::json::Value;
use hd_common::{Error, Result, fsio, pathname, timefmt};
use hd_store::model::{Node, Origin};
use hd_store::{Base, Provenance};

use crate::App;
use crate::hashcache::HashCache;

pub const SOCKET: &str = "admin.sock";
const MAX_REQUEST: u64 = 64 * 1024;
const MAX_REPLY: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST: u64 = 1024 * 1024 * 1024;

pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SOCKET)
}

/// Starts listening on the admin socket.
pub fn start(app: &Arc<App>) -> Result<()> {
    let path = socket_path(&app.config.data_dir);
    // The store's lock is held, so any socket file here is a leftover.
    fsio::remove_stale_socket(&path)?;
    let listener = UnixListener::bind(&path)
        .map_err(|e| Error::new(format!("cannot open the admin socket {}: {e}", path.display())))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    let app = Arc::clone(app);
    std::thread::Builder::new()
        .name("admin".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            for conn in listener.incoming() {
                let Ok(conn) = conn else { continue };
                let app = Arc::clone(&app);
                let _ = std::thread::Builder::new()
                    .name("admin-conn".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let mut reader = BufReader::new(&conn);
                        let reply = match handle(&app, &mut reader) {
                            Ok(v) => v,
                            Err(e) => J::O(vec![("ok", J::Bool(false)), ("error", s(e.message()))]),
                        };
                        let mut out = &conn;
                        let _ = out.write_all(format!("{}\n", reply.render()).as_bytes());
                    });
            }
        })
        .map_err(|e| Error::new(format!("cannot start the admin socket: {e}")))?;
    Ok(())
}

fn read_line(r: &mut dyn BufRead) -> Result<Value> {
    let mut line = Vec::new();
    r.take(MAX_REQUEST).read_until(b'\n', &mut line)?;
    if line.last() != Some(&b'\n') {
        return Err(Error::new("the request line is missing or too long"));
    }
    hd_api::parse(&line)
}

fn ok(mut fields: Vec<(&'static str, J)>) -> J {
    fields.insert(0, ("ok", J::Bool(true)));
    J::O(fields)
}

fn handle(app: &App, reader: &mut BufReader<&UnixStream>) -> Result<J> {
    let req = read_line(reader)?;
    let cmd = hd_api::get_str(&req, "cmd")?;
    let user = || -> Result<String> {
        let u = hd_api::get_str(&req, "user")?;
        if app.accounts.get(&u).is_none() {
            return Err(Error::new(format!("{u} is not in the users file")));
        }
        Ok(u)
    };
    match cmd.as_str() {
        "report" => {
            let kind = hd_api::get_str(&req, "kind")?;
            let good = hd_api::get_bool(&req, "ok")?;
            let message = hd_api::get_str(&req, "message").unwrap_or_default();
            crate::backups::record(&app.config.data_dir, &kind, good, &message)?;
            if !good {
                eprintln!("hd-server: ALERT: the {kind} backup failed: {message}");
            }
            Ok(ok(vec![]))
        }
        "drill-compare" => {
            let user = user()?;
            let taken_ms = hd_api::get_i64(&req, "taken_ms")?;
            let mut manifest = Vec::new();
            let mut buf = vec![0_u8; 64 * 1024];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    break;
                }
                if (manifest.len() + n) as u64 > MAX_MANIFEST {
                    return Err(Error::new("the manifest is too large"));
                }
                manifest.extend_from_slice(&buf[..n]);
            }
            let manifest =
                String::from_utf8(manifest).map_err(|_| Error::new("the manifest is not UTF-8"))?;
            let sample = req.get("sample").and_then(Value::as_bool).unwrap_or(false);
            let r = crate::drill::compare(app, &user, taken_ms, &manifest, sample)?;
            Ok(ok(vec![
                ("files", J::U(r.files as u64)),
                ("missing", J::A(r.missing.into_iter().map(s).collect())),
                ("unknown", J::A(r.unknown.into_iter().map(s).collect())),
            ]))
        }
        "import" => {
            let user = user()?;
            let path = hd_api::get_str(&req, "path")?;
            let absent = req.get("absent").and_then(Value::as_bool).unwrap_or(false);
            let now = timefmt::unix_ms();
            let provenance = Provenance {
                device: "import".into(),
                mtime_ms: req.get("mtime_ms").and_then(Value::as_i64).unwrap_or(now),
                origin: Origin::Import,
                created_ms: req.get("created_ms").and_then(Value::as_i64),
                executable: None,
            };
            // `base_version`: only over that version; anything else there
            // now (an edit made meanwhile) makes this a conflict copy.
            let base = match req.get("base_version").and_then(Value::as_u64) {
                Some(id) => Base::Version(id),
                None if absent => Base::Absent,
                None => Base::Any,
            };
            // Imports count against the quota like any other write: the
            // backups land in someone's drive and take disk space.
            let limit = app.write_limit(&user);
            let result = if limit == 0 {
                Err(Error::new(app.quota_message(&user)))
            } else {
                app.store.write_file(&user, &path, base, reader, limit, &provenance).map_err(|e| {
                    if limit < app.config.max_file && e.message().contains("size limit") {
                        Error::new(app.quota_message(&user))
                    } else {
                        e
                    }
                })
            };
            // A failed import is a backup that did not land: the admins
            // hear of it.
            let c = result.inspect_err(|e| {
                eprintln!("hd-server: ALERT: an import into {user}'s drive failed: {e}");
                app.maintenance.import_failed(&user, e.message());
            })?;
            Ok(ok(vec![
                ("path", s(c.path)),
                ("version", J::U(c.version)),
                ("conflict", J::Bool(c.conflict)),
                ("unchanged", J::Bool(c.unchanged)),
            ]))
        }
        "stat" => {
            let user = user()?;
            let path = hd_api::get_str(&req, "path")?;
            let found = app.store.read(|st| {
                match st.user(&user).and_then(|ns| ns.get(&path)).map(|e| &e.node) {
                    Some(Node::File { versions, .. }) => versions.last().map(|v| {
                        (v.size, v.sha256, versions.len(), v.id, v.origin == Origin::Import)
                    }),
                    _ => None,
                }
            });
            Ok(match found {
                Some((size, sha, n, id, imported)) => ok(vec![
                    ("exists", J::Bool(true)),
                    ("size", J::U(size)),
                    ("sha256", s(hd_api::hex(&sha))),
                    ("versions", J::U(n as u64)),
                    ("version", J::U(id)),
                    ("imported", J::Bool(imported)),
                ]),
                None => ok(vec![("exists", J::Bool(false))]),
            })
        }
        "prune" => {
            let user = user()?;
            let days = hd_api::get_u64(&req, "older_than_days")?;
            let p = crate::prune::Prune {
                dir: hd_api::get_str(&req, "dir")?.trim_matches('/').to_owned(),
                pattern: hd_api::get_str(&req, "pattern")?,
                older_than_ms: i64::try_from(days.min(36_500) * 86_400_000).unwrap_or(i64::MAX),
                keep: usize::try_from(hd_api::get_u64(&req, "keep")?).unwrap_or(usize::MAX),
            };
            let trashed = crate::prune::prune(&app.store, &user, &p, timefmt::unix_ms())?;
            Ok(ok(vec![("trashed", J::A(trashed.into_iter().map(s).collect()))]))
        }
        "checkpoint" => Ok(ok(vec![("seq", J::U(app.store.checkpoint()?))])),
        "fsck" => {
            let deep = req.get("deep").and_then(Value::as_bool).unwrap_or(false);
            let mut options = hd_store::fsck::FsckOptions::thorough(deep);
            options.all_files = req.get("all_files").and_then(Value::as_bool).unwrap_or(deep);
            if let Some(jobs) = req.get("jobs").and_then(Value::as_u64) {
                options.jobs = usize::try_from(jobs).unwrap_or(usize::MAX);
            }
            let r = app.store.fsck_with(&options)?;
            Ok(ok(vec![
                ("versions", J::U(r.versions as u64)),
                ("manifests", J::U(r.manifests as u64)),
                ("chunks", J::U(r.chunks as u64)),
                ("problems", J::A(r.problems.into_iter().map(s).collect())),
            ]))
        }
        "gc" => {
            let dry_run = req.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
            let options = hd_store::gc::GcOptions { dry_run, ..Default::default() };
            let r = app.store.collect_garbage(timefmt::unix_ms(), &options)?;
            Ok(ok(vec![("report", s(format!("{r:?}")))]))
        }
        "scrub" => {
            let r = app.store.scrub(0, &AtomicBool::new(false))?;
            crate::maintenance::check_references(app);
            Ok(ok(vec![
                ("checked", J::U(r.checked as u64)),
                ("bytes", J::U(r.bytes)),
                ("quarantined", J::U((r.quarantined.len() + r.failed.len()) as u64)),
            ]))
        }
        "repair" => {
            let sources: Vec<std::path::PathBuf> = req
                .get("from")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(std::path::PathBuf::from).collect())
                .unwrap_or_default();
            let r = app.store.repair_from(&sources)?;
            crate::maintenance::check_references(app);
            Ok(ok(vec![
                ("versions", J::U(r.versions as u64)),
                ("restored", J::U(r.restored as u64)),
                ("still_damaged", J::A(r.still_damaged.into_iter().map(s).collect())),
            ]))
        }
        other => Err(Error::new(format!("unknown command {other}"))),
    }
}

/// Sends one request (and, for `import`, a body) to the running server.
pub fn call(data_dir: &Path, request: &J, body: Option<&mut dyn Read>) -> Result<Value> {
    let path = socket_path(data_dir);
    let mut conn = UnixStream::connect(&path).map_err(|e| {
        Error::new(format!("cannot reach the server's admin socket {}: {e}", path.display()))
    })?;
    conn.write_all(format!("{}\n", request.render()).as_bytes())?;
    if let Some(b) = body {
        io::copy(b, &mut conn)?;
    }
    conn.shutdown(std::net::Shutdown::Write)?;
    let mut reader = BufReader::new(&conn);
    let mut line = Vec::new();
    (&mut reader).take(MAX_REPLY).read_until(b'\n', &mut line)?;
    let v = hd_api::parse(&line)?;
    if v.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(v)
    } else {
        Err(Error::new(
            v.get("error").and_then(Value::as_str).unwrap_or("the server refused").to_owned(),
        ))
    }
}

/// Whether a server is answering on the admin socket.
pub fn server_running(data_dir: &Path) -> bool {
    UnixStream::connect(socket_path(data_dir)).is_ok()
}

/// Every regular file under `src`, relative, sorted. Symbolic links and
/// other specials are listed separately as skipped.
fn walk(src: &Path) -> Result<(Vec<String>, Vec<String>)> {
    fn go(dir: &Path, rel: &str, files: &mut Vec<String>, skipped: &mut Vec<String>) -> Result<()> {
        let mut names: Vec<_> =
            fs::read_dir(dir)?.map(|e| e.map(|e| e.file_name())).collect::<io::Result<_>>()?;
        names.sort();
        for n in names {
            let Some(name) = n.to_str() else {
                skipped.push(format!("{rel}/{}", n.to_string_lossy()));
                continue;
            };
            let child = pathname::join(rel, name);
            let meta = fs::symlink_metadata(dir.join(name))?;
            if meta.file_type().is_dir() {
                go(&dir.join(name), &child, files, skipped)?;
            } else if meta.file_type().is_file() && pathname::validate(&child).is_ok() {
                files.push(child);
            } else {
                skipped.push(child);
            }
        }
        Ok(())
    }
    let (mut files, mut skipped) = (Vec::new(), Vec::new());
    go(src, "", &mut files, &mut skipped)?;
    Ok((files, skipped))
}

fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut f = fsio::open_nofollow(path)?;
    let mut h = hd_crypto::Sha256::new().map_err(|_| Error::new("SHA-256 failed"))?;
    let mut buf = vec![0_u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let len = h.len();
    Ok((h.finish().map_err(|_| Error::new("SHA-256 failed"))?, len))
}

fn mtime_ms(path: &Path) -> Option<i64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
}

/// The current version of a file in a drive.
struct Current {
    sha256: [u8; 32],
    size: u64,
    version: u64,
    /// It was imported, rather than written through homedrive.
    imported: bool,
}

fn stat(data_dir: &Path, user: &str, path: &str) -> Result<Option<Current>> {
    let v = call(
        data_dir,
        &J::O(vec![("cmd", s("stat")), ("user", s(user)), ("path", s(path))]),
        None,
    )?;
    if v.get("exists").and_then(Value::as_bool) != Some(true) {
        return Ok(None);
    }
    Ok(Some(Current {
        sha256: hd_api::get_hash(&v, "sha256")?,
        size: hd_api::get_u64(&v, "size")?,
        version: v.get("version").and_then(Value::as_u64).unwrap_or(0),
        imported: v.get("imported").and_then(Value::as_bool).unwrap_or(false),
    }))
}

/// Imports `file` as the next version of `path`: only over version `base`
/// (`None`: only where nothing is). Returns the new version, or `None` if
/// something else had taken the place and the file went to a conflict copy.
fn import_one(
    data_dir: &Path,
    user: &str,
    path: &str,
    file: &Path,
    base: Option<u64>,
    mtime_ms: Option<i64>,
    created_ms: Option<i64>,
) -> Result<Option<u64>> {
    let mut fields = vec![("cmd", s("import")), ("user", s(user)), ("path", s(path))];
    match base {
        Some(id) => fields.push(("base_version", J::U(id))),
        None => fields.push(("absent", J::Bool(true))),
    }
    if let Some(m) = mtime_ms {
        fields.push(("mtime_ms", J::I(m)));
    }
    if let Some(c) = created_ms {
        fields.push(("created_ms", J::I(c)));
    }
    let mut f = fsio::open_nofollow(file)?;
    let v = call(data_dir, &J::O(fields), Some(&mut f))?;
    if v.get("conflict").and_then(Value::as_bool) == Some(true) {
        return Ok(None);
    }
    Ok(Some(hd_api::get_u64(&v, "version")?))
}

/// How `import_tree` goes about it.
#[derive(Debug, Default)]
pub struct TreeOptions<'a> {
    /// Older versions named `<path>.v<unix seconds>` in this tree.
    pub versions: Option<&'a Path>,
    /// Leave paths the drive already has alone, without reading them.
    pub only_missing: bool,
    /// Known hashes of the source's files.
    pub cache: Option<&'a mut HashCache>,
}

/// A file's SHA-256 and size, from `cache` while it is unchanged.
fn hash(cache: Option<&mut HashCache>, rel: &str, abs: &Path) -> Result<([u8; 32], u64)> {
    match cache {
        Some(c) => c.hash(rel, abs, hash_file),
        None => hash_file(abs),
    }
}

#[derive(Debug, Default)]
pub struct ImportReport {
    pub imported: usize,
    pub versions: usize,
    pub unchanged: usize,
    /// With `only_missing`: paths the drive already has, left alone
    /// without being read or compared.
    pub present: usize,
    pub skipped: Vec<String>,
    /// Files changed through homedrive since they were imported (or never
    /// imported): left as they are, never replaced by the source's copy.
    pub changed_here: Vec<String>,
}

/// Loads every file under `src` into `user`'s drive under `dest`. With
/// `versions`, files named `<path>.v<unix seconds>` in that tree become
/// older versions of `<path>`, oldest first, keeping their dates. A file
/// whose current content is already stored is left alone, so re-running
/// after an interruption continues where it stopped. A file someone has
/// changed through homedrive is never replaced by the source's copy: it is
/// listed in `changed_here`, and an edit that lands while a file is being
/// imported turns the import into a conflict copy. `log` gets one line per
/// file: its SHA-256, size, and path.
///
/// With `only_missing`, a path the drive already has is left alone without
/// reading the source file, so a drive that is nearly complete imports in
/// the time it takes to read what it lacks. A change made to `src` since an
/// earlier import is then not brought across; verify-tree lists it.
pub fn import_tree(
    data_dir: &Path,
    user: &str,
    src: &Path,
    dest: &str,
    options: TreeOptions<'_>,
    log: &mut dyn Write,
) -> Result<ImportReport> {
    let TreeOptions { versions, only_missing, mut cache } = options;
    pathname::validate(dest)?;
    let (files, skipped) = walk(src)?;
    let mut report = ImportReport { skipped, ..ImportReport::default() };
    for rel in files {
        let abs = src.join(&rel);
        let target = pathname::join(dest, &rel);
        if pathname::validate(&target).is_err() {
            report.skipped.push(rel);
            continue;
        }
        let current = stat(data_dir, user, &target)?;
        if only_missing && current.is_some() {
            report.present += 1;
            continue;
        }
        let (sha, size) = hash(cache.as_deref_mut(), &rel, &abs)?;
        if current.as_ref().is_some_and(|c| c.sha256 == sha) {
            report.unchanged += 1;
            continue;
        }
        if current.as_ref().is_some_and(|c| !c.imported) {
            report.changed_here.push(target);
            continue;
        }
        let mut base = current.as_ref().map(|c| c.version);
        // Only import historical `.v<secs>` versions when the path has no
        // current version yet, so resuming or re-running never appends older
        // versions on top of newer ones (breaking oldest-first ordering).
        if current.is_none()
            && let Some(vdir) = versions
        {
            let dir = vdir.join(pathname::parent(&rel));
            let prefix = format!("{}.v", pathname::name(&rel));
            let mut old: Vec<(i64, PathBuf)> = fs::read_dir(&dir)
                .map(|entries| {
                    entries
                        .filter_map(std::result::Result::ok)
                        .filter_map(|e| {
                            let name = e.file_name().into_string().ok()?;
                            let secs = name.strip_prefix(&prefix)?.parse::<i64>().ok()?;
                            e.file_type().ok()?.is_file().then(|| (secs, e.path()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            old.sort();
            let mut displaced = false;
            for (secs, p) in old {
                let ms = secs.saturating_mul(1000);
                let Some(v) = import_one(data_dir, user, &target, &p, base, Some(ms), Some(ms))?
                else {
                    displaced = true;
                    break;
                };
                base = Some(v);
                report.versions += 1;
            }
            if displaced {
                report.changed_here.push(target);
                continue;
            }
        }
        if import_one(data_dir, user, &target, &abs, base, mtime_ms(&abs), None)?.is_none() {
            report.changed_here.push(target);
            continue;
        }
        report.imported += 1;
        writeln!(log, "{}\t{size}\t{target}", hd_api::hex(&sha))?;
    }
    Ok(report)
}

#[derive(Debug, Default)]
pub struct VerifyReport {
    pub checked: usize,
    pub missing: Vec<String>,
    pub mismatched: Vec<String>,
    pub skipped: Vec<String>,
    /// Differences an operator reviewed and pinned by the source file's
    /// SHA-256, whose source is still exactly that content: not problems.
    pub accepted: usize,
    /// Reviewed paths whose source has changed since: reported as the
    /// differences they are, and listed here too.
    pub changed_since_review: Vec<String>,
}

impl VerifyReport {
    /// Every file is stored as it is in the source, and nothing was
    /// skipped. A skipped file (a symbolic link, a special file, a name the
    /// drive cannot hold) exists only in the source, so retiring the
    /// source would lose it.
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty() && self.mismatched.is_empty() && self.skipped.is_empty()
    }

    /// Clean apart from skipped files the operator has looked at and
    /// accepted.
    pub fn is_clean_accepting_skipped(&self) -> bool {
        self.missing.is_empty() && self.mismatched.is_empty()
    }
}

/// Checks that every file under `src` is the current version of the same
/// path under `dest`, byte for byte (by SHA-256 and size).
///
/// With `quick`, only that each path exists with the same size, without
/// reading the source: enough to find what is missing in moments, and
/// never proof of the content. Only a full check may clear a source for
/// retirement.
pub fn verify_tree(
    data_dir: &Path,
    user: &str,
    src: &Path,
    dest: &str,
    quick: bool,
    cache: Option<&mut HashCache>,
) -> Result<VerifyReport> {
    verify_tree_accepting(data_dir, user, src, dest, quick, cache, &BTreeMap::new())
}

/// [`verify_tree`], where `accepted` maps a source path (relative to `src`)
/// to the SHA-256 of a source file whose difference from the drive, a
/// missing path or different content, has been reviewed. A difference is
/// accepted only while the source file still has exactly that content, so
/// a change since the review is reported again. A reviewed path that
/// matches the drive is simply not a difference.
pub fn verify_tree_accepting(
    data_dir: &Path,
    user: &str,
    src: &Path,
    dest: &str,
    quick: bool,
    mut cache: Option<&mut HashCache>,
    accepted: &BTreeMap<String, [u8; 32]>,
) -> Result<VerifyReport> {
    pathname::validate(dest)?;
    let (files, skipped) = walk(src)?;
    let mut report = VerifyReport { skipped, ..VerifyReport::default() };
    if !quick && let Some(c) = cache.as_deref_mut() {
        // Reading is most of a full check, so it is done by several
        // threads first; the pass below then finds the hashes kept.
        c.warm(src, &files, &hash_file)?;
    }
    for rel in files {
        let target = pathname::join(dest, &rel);
        let abs = src.join(&rel);
        report.checked += 1;
        let missing = match stat(data_dir, user, &target)? {
            None => true,
            Some(c) => {
                let same = if quick {
                    fs::symlink_metadata(&abs)?.len() == c.size
                } else {
                    let (sha, size) = hash(cache.as_deref_mut(), &rel, &abs)?;
                    c.sha256 == sha && c.size == size
                };
                if same {
                    continue;
                }
                false
            }
        };
        if let Some(pinned) = accepted.get(&rel) {
            let (sha, _) = hash(cache.as_deref_mut(), &rel, &abs)?;
            if sha == *pinned {
                report.accepted += 1;
                continue;
            }
            report.changed_since_review.push(target.clone());
        }
        if missing {
            report.missing.push(target);
        } else {
            report.mismatched.push(target);
        }
    }
    Ok(report)
}
