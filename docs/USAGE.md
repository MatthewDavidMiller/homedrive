# Usage

> [!WARNING]
> **Prerelease.** homedrive is prerelease software (0.x) and may have
> issues. Keep an independent backup of anything you store in it. See the
> [README](../README.md).

## Server

```text
hd-server [serve]      Run the server (the container's command); it
                       refuses to start unless HD_DATA_DIR is a store
hd-server init         Make HD_DATA_DIR a new, empty store (it must be
                       empty; this never adopts an existing tree)
hd-server healthcheck  Exit 0 when the local server answers /healthz
hd-server version      Print the version
```

Commands for a running server, through its admin socket (inside the
container, with `podman exec`):

```text
hd-server import --user U --dest PATH [--absent] < FILE
        Store a file (the backup scripts use this)
hd-server import-tree --user U --src DIR [--dest PATH] [--versions DIR]
                      [--only-missing] [--hash-cache FILE]
        Load a directory tree; files in --versions named <file>.v<unix
        seconds> become older versions. Prints "sha256 size path" lines.
        Re-running continues where it stopped, and brings changes made
        to DIR since. A file changed through homedrive since it was
        imported is never replaced by DIR's copy: it is listed as
        CHANGED-HERE (and verify-tree lists it as different).
        --only-missing imports only paths the drive does not have, and
        leaves the rest alone without reading them: for a drive a sync
        client has already filled, it reads only what is missing.
hd-server prune --user U --dir PATH --match GLOB --older-than-days N [--keep N]
        Move old dated backups to the trash: files directly in PATH whose
        names match GLOB (* stands for any characters) once both the time
        they were stored and their modification time are N days old. The
        newest N (default 7) matching files are always kept, so a backup
        job that stops cannot let its folder empty. Trashed files can be
        restored until retention purges them from the trash. Prints a
        TRASHED line for each.
hd-server verify-tree --user U --src DIR [--dest PATH] [--accept-skipped]
                      [--quick] [--hash-cache FILE] [--jobs N]
                      [--accepted FILE]
        Re-hash every file under DIR and compare with what is stored;
        exits 1 on any difference, and on any file the import had to skip
        (a symbolic link, a special file, a name the drive cannot hold),
        which exists only in DIR. Do not trust an import, or retire its
        source, until this is clean. --accept-skipped passes with skipped
        files once you have saved them elsewhere. --quick compares sizes
        only, without reading anything: it finds what is missing in
        moments, but proves nothing about content, so never retire a
        source on it. With --hash-cache, the files whose hash the cache
        lacks are read by --jobs N threads (default: the cores, up to 4),
        so a first full check is bounded by the disk, not by one core.

--accepted FILE lists differences that have been looked at and are
accepted: lines of `<sha256>  <path>` (the `sha256sum` format), the path
under DIR and the SHA-256 of the source content that was reviewed. A file
the drive lacks, or holds other content for, is accepted while its source
still has exactly that content; edit the source and it is reported again,
marked "reviewed, but changed since". A listed path that matches the drive
is not a difference, and a path not listed is never accepted. The summary
counts what was accepted. The list names files, so keep it out of anything
public.

--hash-cache FILE keeps each source file's SHA-256 in FILE, so a later run
(or one continuing after an interruption) reads only files that changed.
A cached hash is used only while the file's inode, size, modification time
and change time are all exactly as they were; every write moves the change
time, and nobody can set it back. A hash is kept only for a file that was
already two seconds old when it was read, so a write within one tick of the
file system's clock cannot hide. FILE belongs to one source tree and is
ignored for another, and is saved every minute. Leave it out for a check
that reads everything afresh.
hd-server drill-compare --user U --taken-ms T [--sample] < MANIFEST
        Compare a restored backup's manifest with the live drive (the
        restore drill does this): every file the drive had at time T must
        be in it, by path or by content, and nothing unknown may be. With
        --sample (the light drill's few files), only the second.
hd-server report-backup --kind K (--ok | --failed) [--message TEXT]
        Record a backup or drill run. A failure reaches the
        administrators, and so does no success for two days (eight for
        "client-copy"). Drills are run by hand, so a quiet one does not.
```

Maintenance commands go through the admin socket when the server is
running, and otherwise open the store themselves:

```text
hd-server fsck [--deep [--all-files]] [--jobs=N] [--repair-tail]
        Check that every live and trashed version can be read back. --deep
        reads and hashes every chunk once, however many versions share it,
        and recomputes the file hash of every current version. --all-files
        recomputes it for older and trashed versions too (their chunks are
        read and verified either way), which can read far more than the
        store holds when files have many versions. --jobs=N reads with N
        threads (default: the cores, up to 4). A long check says how far
        it has got on the server's log every half minute. Exits non-zero
        on any problem and names the affected files. --repair-tail sets a
        damaged final journal record aside in quarantine/ (the store
        refuses to open otherwise).
hd-server gc [--dry-run]
        Collect unreferenced objects: 48 h grace, then 7 days in gc-trash/
        before deletion.
hd-server scrub        Re-verify every object and quarantine any damage
hd-server checkpoint   Write a metadata snapshot now
```

Restoring, on a store the server is not using (a backup extracted with
`borg extract`, or with the server stopped):

```text
hd-server restore-tree --user U --to DIR [--path P] [--manifest FILE]
        Write U's current files (under P) to DIR as plain files, each
        verified against its SHA-256, executables executable, and a
        manifest in sha256sum format (default DIR.sha256). Never writes
        into a directory that has anything in it, or over an existing
        manifest file.
hd-server restore-drill --to DIR [--sample N --seed HEX]
        Read every version back (fsck --deep), then restore every drive
        to DIR/<user>/ with DIR/<user>.sha256, and print when the backup
        was taken (TAKEN_MS). Exits 1 on any problem. With --sample, the
        light drill: restore only the N files the seed picks, each
        verified, from a copy holding just what they need.
hd-server drill-plan --sample N --seed HEX
        On a partial copy of a store: print a NEED line for each object
        the light drill's sample still needs (its path in the store), and
        the sample's size. Extract those and ask again until there are
        none: a manifest has to be there before its chunks are known.
```

**Proving the backups.** The deployment runs the drill when an
administrator asks for it: it extracts the newest backup, runs
`restore-drill` on it, and `drill-compare`s each manifest with the live
drive, then reports the result (`report-backup --kind drill`). The light
drill extracts only the metadata and what a random sample of files needs
(`drill-plan`), restores those (`restore-drill --sample`) and compares
them (`drill-compare --sample`), in minutes rather than hours. It proves
those files restore; only the full drill reads every object. The restored files are plain files with a
`sha256sum` manifest, so they can be copied to any computer and checked
there with `homedrive check-files` or `sha256sum -c`.

**Backups the administrators hear about.** The admin page lists each
backup kind's last success and failure. Administrators also get, in
`GET /api/v1/status` and so as sync-client notifications: a failed
backup or drill, one that has gone quiet, a failed import (how the other
services' backups land), quotas that promise more than the disk has
free, and a system clock running days ahead of the time that has passed.
Retention never trusts such a clock: it keeps its own, which moves on at
most two days a day, so a clock set a year fast cannot empty the trash at
once. A backup run elsewhere can report with an administrator's device
token: `POST /api/v1/backup-report {"kind","ok","message"}`.

**A copy off the server.** A backup on the server's own disks goes with
the server, and anyone with root there can delete it. So an administrator
keeps a copy of the whole store on their own machine, pulled from the
server, out of its reach:

```sh
homedrive backup-store /mnt/external/homedrive-copy   # first run: everything; then only what changed
homedrive store-copy-check /mnt/external/homedrive-copy
homedrive store-copy-restore /mnt/external/homedrive-copy --user alice --to ~/restored/alice
```

The Admin page's "Download the store (.tar)" gives the same copy as one
file. The copy is the store itself (every drive, with its history and
trash), so it can also repair the server's store (`hd-server repair --from
DIR`) or be served by a new server. Each copy is reported; after eight days
without one, the administrators are reminded. Anyone with an
administrator's password or device token can take one.

**Going back further than the server.** The server keeps only a few days
of its own metadata, so what leaves it (trash purged by retention, a
mistake, or anything done by someone with access to the server) would
leave the copy on its next run too. So each run keeps the metadata it
replaces as a generation, named by when it was fetched, in `history/` (or
`sealed-history/`); a run that finds nothing new keeps none. The copy can
be opened as it was at any earlier run:

```sh
homedrive store-copy-check /mnt/external/homedrive-copy      # lists the generations
homedrive store-copy-restore /mnt/external/homedrive-copy --user alice --to ~/restored/alice \
    --generation 20261020T031500Z
homedrive store-copy-decrypt /mnt/external/sealed-copy --to /scratch/plain --generation 20261020T031500Z
```

Generations are never removed, and they cost little: they share their
pieces, so each run adds about what changed in the metadata since the
last, not another copy of it. Every piece is checked when a generation is
opened.

The copy can live on any disk, including the FAT and exFAT ones most USB
disks come with: where a disk cannot make hard links, homedrive writes
with a rename that never replaces a file, which is just as safe.

**Encrypted copies.** Copies are unencrypted unless you ask. To encrypt
one, start it in a new directory with `--encrypt`; you are asked for a
passphrase of at least 12 characters (or set `HOMEDRIVE_COPY_PASSPHRASE`),
and every later run needs it:

```sh
homedrive backup-store /mnt/external/sealed-copy --encrypt    # first run: choose the passphrase
homedrive backup-store /mnt/external/sealed-copy              # later runs ask for it
homedrive store-copy-check /mnt/external/sealed-copy          # every file authenticates, every object intact
homedrive store-copy-decrypt /mnt/external/sealed-copy --to /scratch/plain-copy
homedrive store-copy-restore /scratch/plain-copy --user alice --to ~/restored/alice
```

Every file of an encrypted copy is sealed with AES-256-GCM under keys
stretched from the passphrase with scrypt, and named by a keyed hash, so
the copy shows neither file names nor which content it holds (each file's
size stays visible). A changed, swapped or shortened file is refused.
Nothing is written in the clear while copying. The Admin page's download
takes a passphrase too; open it with `homedrive decrypt-file DOWNLOAD --to
copy.tar`, then unpack it with `tar`. Keep the passphrase somewhere other
than the copy: without it the copy cannot be read, by anyone.

| Variable | Default | Meaning |
|---|---|---|
| `HD_LISTEN` | `127.0.0.1:8080` | Address the HTTP listener binds |
| `HD_DATA_DIR` | `/var/lib/homedrive` | The store |
| `HD_USERS_FILE` | `/run/secrets/homedrive_users` | The accounts (see below) |
| `HD_TRUSTED_PROXIES` | unset | Proxy IPs whose `X-Forwarded-For` is believed |
| `HD_SECURE_COOKIES` | `true` | `false` only for plain-HTTP development |
| `HD_MIN_FREE_GB` | `1` | Free space below which the store refuses writes |
| `HD_MAX_FILE_GB` | `1024` | The largest file accepted |
| `HD_KEEP_ALL_DAYS` | `30` | Keep every old version this long, then thin (at least 7) |
| `HD_TRASH_DAYS` | `90` | Keep deleted files this long (at least 7) |
| `HD_MAINTENANCE_HOURS` | `24` | Retention and GC interval; `0` off |
| `HD_SCRUB_DAYS` | `30` | Full re-verification interval; `0` off |
| `HD_SCRUB_MBPS` | `50` | Scrub read rate ceiling |
| `HD_EXPORT_DIR` | `/srv/exports` | Where exports are written |
| `HD_EXPORTS` | unset | `user:path=>name,...`: plain-file copies kept current (e.g. `alice:Music=>music`) |
| `HD_ALERT_CHANGED` | `200` | Files changed in one hour that raise an unusual-activity alert |
| `HD_ALERT_DELETED` | `200` | Files deleted in one hour that raise one |
| `HD_ALERT_SUSPICIOUS` | `10` | Changes in one hour that look like encryption and raise one |

The users file:

```json
{"version": 1, "users": [
  {"name": "alice", "password": "8 to 128 characters", "admin": true, "quota_gb": 500},
  {"name": "bob", "password": "another one", "quota_gb": 200}
]}
```

Names are 1-64 characters from `A-Z a-z 0-9 . _ -`, every account needs a
`quota_gb`, there must be at least one admin, and at most 50 accounts. Any problem refuses the whole file.
Removing someone stops them signing in, and their files stay.

**Quotas.** `quota_gb` (required, whole GiB) limits what a drive holds,
counting every version of every file and the trash at full size. Storage
deduplicates, so the disk never holds more than the drives' totals, and
the server refuses to start if the quotas, plus what the drives of
removed accounts hold, plus `HD_MIN_FREE_GB`, add up to more than the
store's disk. The drives therefore can never fill it.

A drive at its quota refuses new content (507, with the reason), and its
owner's sync clients and web UI say so. Every route is held to it:
uploads of unknown length stop at the quota, chunks uploaded for a commit
not yet made count, and so do imports (`homedrive_import_path.sh`, a
backup into a full drive fails and says why). Nothing stored is touched.
Restores and rewinds are never refused: they reuse content already
stored, and are how a drive is recovered. Deleting files frees room only
once retention purges them from the trash, so the way out is a larger
quota.

If something else uses the store's disk, so that the drives' remaining
room exceeds the free space, admins are warned (log, admin page, and their
sync clients). The free-space reserve still stops writes before the disk
fills.

**Unusual activity.** Every five minutes the server looks at each drive's
last week: within any hour, more than `HD_ALERT_CHANGED` files changed in
place, more than `HD_ALERT_DELETED` deleted, or `HD_ALERT_SUSPICIOUS`
changes that look like encryption (the same test the sync client uses,
on the old and new content) raise an alert. This covers WebDAV and the
web UI, which have no client-side guard. Imports, restores, rewinds and
copies do not count, so the nightly backups do not set it off. The owner's
sync clients show it, the web UI shows a banner with the way to Rewind,
the admin page lists it, and the log has an `ALERT` line. Retention leaves
that drive alone (nothing thinned or purged) until the owner dismisses the
alert in the web UI. Only a signed-in browser can dismiss it, never a
device token that ransomware could have taken. Dismissals are kept in
`alerts-dismissed.json` in the data directory.

**Devices.** Register one with the account password and keep the token it
returns. The token is shown only once:

```sh
curl -u alice -d '{"name":"laptop"}' https://drive.example/api/v1/devices
```

Use it as `Authorization: Bearer <token>`, or as the password for WebDAV
and rclone. Revoke one with `DELETE /api/v1/devices/<id>`.

## The sync client's GUI

Start `homedrive` with no arguments, or double-click `homedrive.exe` on
Windows. It opens a page in your browser, served by the client on this
computer, with a short wizard: the server's address, your user name and
password, and the folder to sync. You can browse to a folder or make a new
one, and syncing starts as soon as you finish. A folder that already has
files needs a tick to say they should be merged with the server.

After that the same page shows each folder's state, live while a round is
running, lists anything that did not sync, lets you approve deletions held
back, and adds more folders. **Up to date** means a round finished here with
nothing left to do; a problem listed while **Syncing now** shows is from the
last round to finish. Each folder also says when it was last checked and
when something in it last changed.

**History** lists what homedrive changed in each folder, newest first: files
uploaded, downloaded, deleted here or on the server, kept as both copies
after a conflict, or repaired, and rounds that failed and why. The last 1000
changes are kept, in `history.jsonl` in the folder's state folder. A round
that changes thousands of files names the first 200 and counts the rest.
Times show how long ago something happened; hover over one for the date and
time, in UTC.
Starting `homedrive` again brings the page back. Your password is used once
to register the computer and is not saved.

The wizard offers to start homedrive when you sign in, and the page can turn
that on or off. It is for your user alone and needs no administrator: an
entry in the `Run` key on Windows, and an autostart entry on Linux, which
desktop sessions read. On a server, use `contrib/systemd/homedrive.service`.

A tray icon opens the page and quits the program, and turns amber when
something needs you. On Linux it needs a panel that shows
StatusNotifierItems: KDE does, and GNOME with the AppIndicator extension.
On Windows, new icons may start in the area behind the arrow on the taskbar.

**Stop syncing this folder** leaves your files where they are, here and on
the server, and forgets what was synced. If you add the folder again, a file
you deleted meanwhile comes back from the server, rather than being deleted
there. **Sign out** does that for every folder, removes this computer from
your account, and lets you sign in again or connect to another server.

If homedrive ever crashes, the reason is in `crash.log` in its state folder:
`%LOCALAPPDATA%\homedrive\state` on Windows, `~/.local/state/homedrive` on
Linux. On Windows, a copy started without a console logs to `daemon.log` there.

The GUI runs inside the daemon, so closing the browser does not stop
syncing; **Quit homedrive** does. `homedrive daemon --no-gui` runs without
either.

The commands below do the same work, for scripts and servers.

## The sync client (Linux)

Download `homedrive-<version>-linux-x86_64` from the
[releases](https://github.com/MatthewDavidMiller/homedrive/releases), check
it against `SHA256SUMS`, and install it as `homedrive` on your `PATH`. It is
one static file that needs nothing else installed. `make linux` builds the
same thing, as `dist/homedrive`.

```sh
homedrive login --server https://drive.example --user alice   # asks for the password
homedrive add-folder ~/Drive                    # the whole drive
homedrive add-folder ~/Photos --remote Photos   # one folder of it
homedrive sync                                  # one round
homedrive daemon                                # keep syncing
homedrive status                                # and what is held back
homedrive confirm                               # approve what is held back
homedrive verify                                # check every file now
homedrive rewind Docs --days 2                  # preview a rewind
homedrive rewind Docs --days 2 --apply          # and do it
homedrive restore Docs --to ~/restored/Docs     # plain files, verified, + a manifest
homedrive check-files ~/restored/Docs ~/restored/Docs.sha256
```

One process syncs a folder at a time. While the daemon runs, `sync`
leaves its folders alone, and `confirm` and `verify` leave a request the
daemon carries out on its next round.

To keep it running, install `contrib/systemd/homedrive.service` as a user
service; its comments say how.

The server address must be `https://`; `http://` is accepted only for a
server on the same computer. Adding an ignore pattern stops those files
(and everything in a folder it matches) syncing both ways but never
deletes them, here or on the server. A folder on
another disk mounted inside a synced folder, and anything the client
cannot read, are left alone and reported; sync such a disk as a folder of
its own.

File contents, modification times and the execute permission are synced.
Other permissions, extended attributes, ACLs and symbolic links are not.
They are never lost on this computer, though: when a download replaces a
file, the new content keeps the old file's extended attributes and ACL
(on Windows, its alternate data streams). A file whose attributes may
hold data of their own (Linux `user.*` attributes, alternate data streams
other than Windows' download mark) is never put in the expiring trash
when it is replaced or deleted; it goes to `.homedrive/kept/` instead.

Renames sync as the file disappearing from one name and appearing at
another, so a chain of renames (one file renamed over another, two
swapped, folders moved into each other's places) is nothing special: each
name ends up with the content it has, and whatever a name held before
stays in the trash or the server's history.

**Repositories.** A `.git` (or `.hg`, `.svn`, `.bzr`, `.jj`) folder inside a
synced folder is synced, but as a whole:
- never while it is in use: a lock file in it, or a change in the last
  five seconds, leaves it for a later round (the working tree syncs as
  usual). Lock files themselves are never synced. A lock left behind by a
  git that crashed keeps the repository waiting, and is reported;
- a repository's objects reach the server and the other machines before
  the refs that name them;
- when both machines changed the same file in it (both committed on
  `main`, say), there is no conflict copy, which git could not see. Every
  commit this machine's copy named is kept as a ref under
  `refs/homedrive/<time>/` (`git for-each-ref refs/homedrive` lists them;
  merge or delete them as you like), so git never prunes those commits.
  The file itself is kept in `.homedrive/kept/`, and the other machine's
  version takes its place.

Even so, a repository is best committed to on one machine at a time, with
a sync in between; for real collaboration, push and pull through a git
remote.

The client never deletes or overwrites a local file without keeping the
old content:
- in the folder's `.homedrive/trash/` for 30 days;
- and on the server as a version or in its trash.

A file that changed at the very moment the client moved it aside, and
could not go back because another program created a new file at its
name, may be the only copy of that change. It is kept in
`.homedrive/kept/`, which is never emptied, and reported.

If the folder disappears (an unmounted disk) or loses its
`.homedrive-root` marker, the client stops and changes nothing. If a round
would delete unusually many files, it holds those deletions back until
you run `homedrive confirm`. When two machines change the same file, both
copies are kept: yours becomes `<name> (conflict <device> <date>).<ext>`.

**Ransomware.** Changes to many files within an hour (more than 100, or
more than 20 that are over a quarter of the folder) are held back until
you run `homedrive confirm`. So are changes that look like encryption:
a document whose content turns random, or a photo or archive that loses
its file signature. Ten of those within an hour hold back every change
and every deletion in the folder, and tell you, so the encrypted copies
never replace the good ones on the server or your other computers. One
file saved many times counts once. If encrypted copies did get through,
rewind the folder (below).

**Damage on this computer's disk.** The client re-reads synced files in
the background, about once every two weeks for each, and compares them
with what it synced. A file whose content changed although nothing wrote
to it (its size, times and inode are as they were) was damaged by the
disk. The server's copy takes its place, the damaged copy is kept in
`.homedrive/damaged/` (never deleted), and you are told. A file that
reads differently each time is left alone and reported: the disk or
memory may be failing. `homedrive verify` checks every file now.

**Rewind.** `homedrive rewind PATH --hours N` (or `--days N`) puts a folder
of the drive back as it was then, and so does Rewind at the bottom of
each folder in the web UI. It shows what it would do first; `--apply`, or
the web UI's second button, does it. Files changed since get their
earlier content back as a new version, and files deleted since come back
from the trash, beside any new file that took their name. Files made
since stay, and every version since stays in each file's history, so a
rewind is itself undone by another. Your computers then sync the result.
For a time more than 30 days back, a file gets the nearest version
retention kept. Files moved since stay where they were moved to.

**Notifications.** The daemon tells you, as a desktop notification, when
something needs you:
- deletions or changes held back, and the command that confirms them;
- changes that look like encryption (possible ransomware);
- files damaged on this computer's disk and repaired from the server;
- a conflict, and the name your copy was kept under;
- files that could not sync;
- a folder that has not synced for half an hour (an unmounted disk, a
  missing marker, an unreachable server);
- the server restored from a backup;
- damage the server reports in its store (checked every 10 minutes);
- files left out of sync for over an hour (a name the drive cannot hold,
  a symbolic link, a file that changes during every upload): they are not
  backed up. Fix or rename them, or add an ignore pattern to leave them
  out on purpose;
- for administrators: failed or silent backups and restore drills, and
  failed imports.

A lasting problem is shown again at most once a day. Everything shown is
also written to the daemon's log (`journalctl --user -u homedrive`).
Notifications go to the desktop's notification service over the D-Bus
session bus. If the daemon runs as a systemd user service, it already has
the bus. Check that notifications reach your desktop with
`homedrive test-notification`.

## The sync client on Windows

The daemon runs behind everything else on the computer, so a game or anything
else in use goes first for the processor and the disk. A large sync takes
longer for it, even with nothing else running: on Windows, about three times
as long for many small files. `homedrive sync` run by hand runs at normal
priority. The same applies on Linux, through `nice` and the idle I/O class.

Download `homedrive-<version>-windows-x86_64.exe` from the
[releases](https://github.com/MatthewDavidMiller/homedrive/releases), rename
it `homedrive.exe`, and check it against `SHA256SUMS`. Releases are signed
with a personal self-signed code-signing certificate, so Windows reports the
signature as valid only on a computer that trusts it (the `windows-config`
project imports it; its public certificate is `certs/matt-code-signing.cer`).
`make windows` builds the same thing, unsigned: a single file with OpenSSL
linked in. It uses the same commands as on Linux:

```bat
homedrive.exe login --server https://drive.example --user alice
homedrive.exe add-folder C:\Users\alice\Drive
homedrive.exe sync
```

Configuration is in `%APPDATA%\homedrive`, and sync state is in
`%LOCALAPPDATA%\homedrive\state`. OpenSSL on Windows has no system
certificate store, so the Let's Encrypt roots are built in. A server using a
private certificate authority needs its PEM file, through `--ca-file` or the
wizard's certificate field.

To prove a folder copied into a synced folder arrived whole, before you
retire the original, run `contrib/windows/compare-folders.ps1`:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File compare-folders.ps1 -Source D:\Old -Destination D:\New
```

It changes nothing. Every file in the source must be in the destination with
the same SHA-256. Anything it could not read fails, files only in the
destination are listed, and a report goes to your Desktop. `-SkipFiles` and
`-SkipFolders` replace the names it leaves out. It checks these two folders,
not the server, so wait for the page to say "Up to date" as well.

The GUI sets up starting at sign-in. On Windows a console window shows for
about a second whenever `homedrive.exe` starts this way, or from a
double-click, because the same program is also the command-line tool.

Windows cannot hold two names that differ only in letter case, including
letters beyond ASCII (`RÉSUMÉ.txt` and `résumé.txt`), or names like `CON`,
ones containing `:`, or ones ending in a dot or a space. Such paths are
skipped and reported, never renamed or merged; two folders that differ only
in case are skipped with everything inside them. A rename here that changes
only letter case stays local: the file keeps syncing, and other devices
keep the old spelling.

On Windows the daemon's notifications appear as notification-area
balloons (toasts on Windows 10 and 11), and are also written to its log
(standard error). `homedrive.exe test-notification` shows one. Windows
has no execute permission: a file's executable flag is kept as it is on
the server when it is edited there.



Open `https://drive.example/` and sign in with your account password. It
covers files, photos, history, trash, devices and, for admins, an admin
page. It works on a phone, and no page uses JavaScript. A
server restart signs everyone out.

### Backing up an iPhone's photos (Photos)

There is no homedrive app for iPhone or iPad. Photos are backed up by a
Shortcut in Apple's Shortcuts app, which Siri builds from a prompt, and
which runs by itself whenever the phone is charging. It needs no Apple
account.

Do these steps on the iPhone, from `https://drive.example/photos`:

1. Name the phone (`iPhone` by default) and tap **Create photo backup
   token**. Photos go into `Photos/<name>/` with the names the phone
   gives them. Use a different name for each phone. The token appears at
   the top of the page once; keep the page open until step 3.
2. Copy the prompt in the box (tap it, **Select All**, **Copy**). It has
   this server's address in it but not the token, so Siri never sees the
   token. Open **Shortcuts**, tap **+**, and paste the prompt into the box
   that asks what the Shortcut should do. Check what Siri made: **Find
   Photos** has no filters, the date in the **Text** action and in the
   `X-Created` header say **ISO 8601**, and **Get Item from List** takes its
   index from the second repeat.
3. Put the token in. Both **Get Contents of URL** actions have an
   `Authorization` header whose value reads `PASTE-AUTHORIZATION-HERE`. In
   each, open the action's details and **Headers**, tap the value, delete
   all of it, and paste the line the page showed after you created the
   token: the word `Bearer`, a space, and the token. Type nothing else.
4. Plug the phone in and tap the play button once to start the first
   backup, which can take hours for a large library.

The Shortcut sends the server one list of every photo on the phone, by
name and the second it was taken, and uploads only the ones the drive
lacks. A Shortcut made before this asks about each photo instead, which is
much slower; build it again to change over. Each run after the first sends only new photos, including old photos
saved to the phone later. A photo edited on the phone after its backup is
not sent again; the original stays in the drive.

The token can only add photos to its own folder. It cannot read, list,
replace, move or delete anything, and WebDAV, the sync API and the web
pages refuse it. Revoke it on Devices if the phone is lost. A leaked
token can still fill the account's quota with files until it is revoked,
and the Shortcut holds it, so do not share the Shortcut (an iCloud link
to it includes the token).

If a request reaches the photo addresses without a usable token, the
page says so, and why: no `Authorization` header, a header that is not
`Bearer` and the token, or a token that was not recognized (copied
wrongly, or revoked). A header holding only the token also works. The
notice clears once a request with a working token arrives.

The **Phones** table on the Photos page shows each phone's photos in the
drive, when the last one arrived, and the last problem the Shortcut met,
in plain words, for example a date that is not set to ISO 8601. The next
request that succeeds clears it; the server's log keeps a line for every
failed one, with the photo's name and the reason (`photo request failed`).

It never deletes or replaces anything. A different photo with a name
already in the folder (phones reuse names, and the Shortcuts app calls
every edited photo "RenderedImage") is kept beside it with the time it was
taken in its name, in UTC: `RenderedImage (2026-11-20 140000).JPG`. A name
with no extension gets one from the photo's type (HEIC, JPG, PNG, MOV and
so on). Photos stored by an earlier version keep the names they have.

**Freeing space on the phone.** Deleting photos from the phone after a
backup changes nothing in the drive: the Shortcut only ever adds, and
never compares the phone with the drive, so it cannot see that a photo has
gone. Delete photos from the phone once the Phones table shows as many as
the phone has and no problem. Check a few in Files first, since the phone
may send converted copies (a JPEG for a HEIC photo). Once the phone no
longer has them, the drive's copies are the only ones, so keep them out of
anything that deletes: a sync client folder that covers `Photos/` mirrors
that computer's deletions into the trash, and the trash empties after 90
days.

## WebDAV and rclone

The WebDAV address is `https://drive.example/dav/<user>/`. Sign in with
your name and a device token. An rclone remote:

```ini
[homedrive]
type = webdav
url = https://drive.example/dav/alice
vendor = other
user = alice
pass = <the token, put through `rclone obscure`>
```

Deleting or overwriting through WebDAV is never final. Deleted files go
to the trash, and overwritten ones keep their old versions. A folder
spoiled through any route can be put back as it was with Rewind (see the
sync client section).

If `serve` says the data directory "has no store.id", check that the
store's disk is mounted before doing anything else. Run `init` only for a
brand-new store.

Later milestones add the store, the sync API, WebDAV, the web UI, the
maintenance commands (`fsck`, `gc`, `scrub`, `checkpoint`, `import`,
`import-tree`, `verify-tree`) and the `homedrive` client. Each is
documented here as it lands.
