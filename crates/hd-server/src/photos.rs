//! Photo backup from an iPhone, through a Shortcut in Apple's Shortcuts
//! app. `/photos` makes the Shortcut's token and shows a prompt, with the
//! server's address and the token filled in, that Siri turns into the
//! Shortcut.
//!
//! The Shortcut lists every photo on the phone, oldest first, and sends the
//! list in one request; the server answers with the ones it lacks, and only
//! those are uploaded. A run that stops partway therefore does not repeat
//! what it finished. There is no date filter: the Shortcuts app can filter
//! only by when a photo was taken, so a photo saved today with an old date
//! would slip past one.
//!
//! The Shortcut holds a **photo backup token**, a device token with
//! [`Access::Photos`](hd_store::model::Access). It works only on the
//! endpoints here, and only for its own folder, named by the device; the
//! sync API, WebDAV and the web pages refuse it. A lost phone or a shared
//! Shortcut can add photos, and nothing else.
//!
//! - `POST /api/v1/photos/missing`, with a body of one line per photo,
//!   `name|created` (both as below), answers the numbers, counted from 1,
//!   of the lines whose photo the folder does not hold, one per line. A line
//!   it cannot read counts as missing; if it can read none, it answers 400.
//! - `GET /api/v1/photos/have` (for Shortcuts built before `missing`), with
//!   `X-Name` (the photo's name, with or
//!   without its extension) and `X-Created` (when it was taken: RFC 3339,
//!   which is the Shortcuts app's ISO 8601, or seconds since 1970),
//!   answers the text `yes` when this phone's folder holds a photo of that
//!   name taken at that second, and `no` otherwise. The Shortcut uploads on
//!   any answer but `yes`, so a misconfigured Shortcut sends photos rather
//!   than skipping them.
//! - `POST /api/v1/photos/upload`, with the photo as the request body
//!   (Request Body: File) or in a form field named `file`, and `X-Name` and
//!   `X-Created`, answers `uploaded`, `copy` (kept beside
//!   a different photo with the same name; phones reuse names) or
//!   `unchanged`.
//!
//! The photo streams into the store, which hashes it as it arrives. Every
//! upload commits with base "absent", so a photo never becomes a version of
//! another photo, and nothing here replaces, moves or deletes. A photo is
//! matched by name and time only, so one edited on the phone after its
//! backup is not sent again; the original stays in the drive.
//!
//! A Shortcut shows nobody the server's answers, so the last problem each
//! photo token met is kept in memory and shown on `/photos`, and every
//! failed request is logged as a warning with the photo's name.

use std::collections::HashMap;
use std::fmt::Write as _;

use hd_common::{pathname, timefmt};
use hd_http::{Method, Request, Response};
use hd_store::model::{Access, Node, Origin};
use hd_store::{Base, Provenance};

use crate::App;
use crate::auth::Who;
use crate::html::{self, Tone, esc};
use crate::multipart::{self, Multipart};
use crate::web::Session;

/// The folder photos go under, one subfolder per device.
pub const ROOT: &str = "Photos";
/// The longest device name.
pub const MAX_DEVICE: usize = 64;
/// The longest list of photos: some hundreds of thousands of lines.
const MAX_LIST: usize = 16 << 20;

/// The folder for `device`, or why the name cannot be used. It must be one
/// folder name that every client can make.
pub fn device_folder(device: &str) -> Result<String, String> {
    if device.trim() != device {
        return Err("a device name cannot start or end with a space".into());
    }
    if device.is_empty() {
        return Err("name this device".into());
    }
    if device.len() > MAX_DEVICE {
        return Err(format!("a device name is at most {MAX_DEVICE} bytes"));
    }
    if device.contains('/') || device.chars().any(char::is_control) {
        return Err("a device name cannot hold '/' or control characters".into());
    }
    pathname::validate(device).map_err(|e| e.message().to_owned())?;
    if let Some(why) = pathname::windows_problem(device) {
        return Err(format!("a device name {why}"));
    }
    Ok(format!("{ROOT}/{device}"))
}

/// A photo's file name, checked to be one valid name.
fn file_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() || name.contains('/') || name.chars().any(char::is_control) {
        return Err(format!("{name:?} is not one file name"));
    }
    pathname::validate(name).map_err(|e| e.message().to_owned())?;
    Ok(name)
}

/// Splits a photo name into `(stem, Some(ext))` only when it carries a real
/// extension (`has_extension`), so names like `a.123456` keep their full stem.
fn split_ext(name: &str) -> (&str, Option<&str>) {
    if has_extension(name)
        && let Some((stem, ext)) = name.rsplit_once('.')
    {
        (stem, Some(ext))
    } else {
        (name, None)
    }
}

/// Coarse media class for an extension so an iOS HEIC->JPG conversion
/// (`IMG_0001.JPG` vs `IMG_0001.HEIC`) still matches, while a photo and its
/// video companion (`IMG_0001.HEIC` vs `IMG_0001.MOV`), RAW+JPEG pairs
/// (`IMG_0001.DNG` vs `IMG_0001.JPG`), or non-media suffixes (`photo.1` vs
/// `photo.2`) never mask each other.
#[derive(PartialEq, Eq)]
enum MediaClass<'a> {
    Image,
    Raw,
    Video,
    Other(&'a str),
}

fn media_class(ext: &str) -> MediaClass<'_> {
    if matches!(
        ext.to_ascii_uppercase().as_str(),
        "HEIC" | "HEIF" | "JPG" | "JPEG" | "PNG" | "WEBP" | "GIF" | "TIF" | "TIFF"
    ) {
        MediaClass::Image
    } else if matches!(ext.to_ascii_uppercase().as_str(), "DNG" | "CR2" | "CR3" | "NEF" | "ARW") {
        MediaClass::Raw
    } else if matches!(ext.to_ascii_uppercase().as_str(), "MOV" | "MP4" | "M4V" | "AVI" | "3GP") {
        MediaClass::Video
    } else {
        MediaClass::Other(ext)
    }
}

fn same_media(a: &str, b: &str) -> bool {
    match (media_class(a), media_class(b)) {
        (MediaClass::Other(x), MediaClass::Other(y)) => x.eq_ignore_ascii_case(y),
        (x, y) => x == y,
    }
}

/// Whether `file`, a name in the photo folder, is the photo named `name`:
/// the same stem, or one kept beside another photo that had the name, which
/// is dated (`RenderedImage (2026-11-20 140000).JPG`) or, if the same
/// photo came twice with different bytes, a conflict copy
/// (`IMG_0001 (conflict ...).HEIC`). When `name` carries an extension, the
/// media class must match so companion files (`IMG_0001.HEIC` vs
/// `IMG_0001.MOV`, RAW+JPEG pairs) never mask each other.
fn same_photo(file: &str, name: &str) -> bool {
    let (file_stem, file_ext) = split_ext(file);
    let (name_stem, name_ext) = split_ext(name);
    if let Some(ne) = name_ext
        && !file_ext.is_some_and(|fe| same_media(fe, ne))
    {
        return false;
    }
    file_stem == name_stem
        || file_stem
            .strip_prefix(name_stem)
            .is_some_and(|rest| rest.starts_with(" (conflict ") || is_dated(rest))
}

/// ` (2026-11-20 140000)`: the time a photo was taken, as the server adds it
/// to a name another photo already had.
fn is_dated(rest: &str) -> bool {
    let b = rest.as_bytes();
    b.len() == 20
        && rest.starts_with(" (")
        && rest.ends_with(')')
        && b[2..6].iter().all(u8::is_ascii_digit)
        && b[6] == b'-'
        && b[9] == b'-'
        && b[12] == b' '
        && b[13..19].iter().all(u8::is_ascii_digit)
        && b[7..9].iter().all(u8::is_ascii_digit)
        && b[10..12].iter().all(u8::is_ascii_digit)
}

/// Earliest plausible photo timestamp: 1900-01-01T00:00:00Z, so digitized
/// pre-1970 family photos are accepted while obviously bogus dates are not.
const MIN_PHOTO_SECS: i64 = -2_208_988_800;

/// When the photo was taken, in whole seconds: RFC 3339 (the Shortcuts
/// app's ISO 8601 format) or seconds since 1970. A time the photo cannot
/// have is `None`.
fn created_secs(text: &str, now_ms: i64) -> Option<i64> {
    let text = text.trim();
    let secs = match text.parse::<i64>() {
        Ok(secs) => secs,
        Err(_) => timefmt::parse_rfc3339(text)?.0,
    };
    (secs != 0
        && secs >= MIN_PHOTO_SECS
        && secs.saturating_mul(1000) <= now_ms.saturating_add(86_400_000))
    .then_some(secs)
}

/// The words standing in for the Authorization header's whole value in the
/// Siri prompt. The page gives the real value (`Bearer` and the token) to
/// paste over all of it once the Shortcut is built, so the token never goes
/// to Siri, and there is no word to keep and no word to type.
pub const AUTH_PLACEHOLDER: &str = "PASTE-AUTHORIZATION-HERE";

/// The Siri prompt, with this server's addresses filled in and
/// [`AUTH_PLACEHOLDER`] where the Authorization value goes.
pub fn siri_prompt(origin: &str) -> String {
    let token = AUTH_PLACEHOLDER;
    format!(
        "Create a shortcut named \"Back up photos to homedrive\" that runs when the \
iPhone is connected to power, without asking. It must do exactly this:

1. Find Photos. Add no filters at all. Sort by Date Created, Oldest First. \
Limit off.

2. Repeat with each item in the Photos from step 1. Inside the repeat:

   a. Text containing exactly: the Repeat Item's Name, then the character |, \
then the Repeat Item's Date Created formatted as ISO 8601 with the time \
included. No spaces.

   End Repeat.

3. Combine the Repeat Results with New Lines.

4. Get Contents of URL
   - URL: {origin}/api/v1/photos/missing
   - Method: POST
   - Headers:
     - Authorization: {token}
   - Request Body: File, with the Combined Text from step 3 as the file.
   The reply is plain text with one number per line.

5. Split the Contents of URL from step 4 by New Lines.

6. Repeat with each item in the Split Text from step 5. Inside the repeat:

   a. Get Item from List: the item at the index given by the Repeat Item, \
from the Photos from step 1.

   b. Get Contents of URL
      - URL: {origin}/api/v1/photos/upload
      - Method: POST
      - Headers:
        - Authorization: {token}
        - X-Name: the Name of the item from step 6a
        - X-Created: the Date Created of the item from step 6a, formatted as \
ISO 8601 with the time included
      - Request Body: File, with the item from step 6a as the file. Do not \
use Form or JSON: the photo itself is the body.

   End Repeat.

Do not add any other filters, actions or conditions. Keep the \
Authorization headers exactly as written: their value is filled in later."
    )
}

/// What `/photos` reports for one photo backup token.
struct PhoneStatus {
    name: String,
    photos: usize,
    last_ms: Option<i64>,
    problem: Option<(i64, String)>,
}

impl App {
    /// Notes the problem a photo token's request met, for `/photos`.
    fn photo_problem(&self, device_id: u64, why: &str) {
        let mut p = self.photo_problems.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        p.insert(device_id, (timefmt::unix_ms(), why.to_owned()));
    }

    fn photo_ok(&self, device_id: u64) {
        let mut p = self.photo_problems.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        p.remove(&device_id);
        // A token works, so whatever was refused before is behind us.
        *self.photo_refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Notes a request to the photo addresses that carried no usable token,
    /// and why, for `/photos`: a Shortcut shows nobody the answer, and with
    /// no token there is no phone to blame it on.
    pub(crate) fn note_photo_refused(&self, req: &Request<'_, '_>) {
        let why = match req.header("authorization").map(str::trim) {
            None | Some("") => "No Authorization header arrived: add a header named Authorization \
                 to the Shortcut's action, with the line from the top of this page."
                .to_owned(),
            Some(v)
                if v.eq_ignore_ascii_case("bearer")
                    || v.to_ascii_lowercase().starts_with("bearer ") =>
            {
                "The token after Bearer was not recognized: it may have been copied wrongly, or \
                 revoked on Devices. Make a new one and paste its line."
                    .to_owned()
            }
            Some(v) if v.starts_with("hd1_") => {
                "The token was not recognized: it may have been copied wrongly, or revoked on \
                 Devices. Make a new one and paste its line."
                    .to_owned()
            }
            Some(_) => "The Authorization header is not Bearer followed by the token: delete its \
                 whole value and paste the line from the top of this page."
                .to_owned(),
        };
        *self.photo_refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((timefmt::unix_ms(), why));
    }

    fn phone_statuses(&self, user: &str) -> Vec<PhoneStatus> {
        let phones = self.store.read(|st| {
            let Some(ns) = st.user(user) else {
                return Vec::new();
            };
            ns.devices
                .values()
                .filter(|d| d.access == Access::Photos)
                .map(|d| {
                    let folder = format!("{ROOT}/{}", d.name);
                    let mut photos = 0;
                    let mut last_ms = None::<i64>;
                    for (_, e) in ns.subtree(&folder) {
                        if let Node::File { versions, .. } = &e.node
                            && let Some(v) = versions.last()
                        {
                            photos += 1;
                            last_ms = Some(last_ms.map_or(v.created_ms, |l| l.max(v.created_ms)));
                        }
                    }
                    (d.id, PhoneStatus { name: d.name.clone(), photos, last_ms, problem: None })
                })
                .collect::<Vec<_>>()
        });
        let problems =
            self.photo_problems.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        phones
            .into_iter()
            .map(|(id, mut status)| {
                status.problem = problems.get(&id).cloned();
                status
            })
            .collect()
    }

    /// `GET /photos`, and the answer to making a token, which shows the
    /// token once.
    pub(crate) fn photos_page(
        &self,
        s: &Session,
        origin: &str,
        made: Option<(&str, &str)>,
        flashes: Vec<(Tone, String)>,
    ) -> Response<'static> {
        let csrf = self.csrf(s);
        let mut b = String::from(
            "<h1>Photos</h1>\n<p class=\"page-intro\">Back up an iPhone's photos and videos \
             with a Shortcut that Siri builds for you. It runs whenever the phone is \
             charging, sends only photos the drive does not have, and puts them in \
             <strong>Photos/</strong> and a folder named for the phone. Do these steps on \
             the iPhone.</p>\n",
        );
        if let Some((name, token)) = made {
            let _ = writeln!(
                b,
                "<section class=\"card\"><h2>Authorization value for {}</h2><p>Keep this page \
                 open: you paste this line into the Shortcut in step 3, and it is not shown \
                 again. It is the word <code>Bearer</code>, a space, and the phone's token. \
                 Copy it when you get there: tap the box, then <strong>Select All</strong> \
                 and <strong>Copy</strong>.</p>\
                 <input type=\"text\" class=\"setup-token\" readonly value=\"Bearer {}\" \
                 aria-label=\"The Authorization value\"></section>",
                esc(name),
                esc(token)
            );
        }
        let _ = writeln!(
            b,
            "<section class=\"card\"><h2>1. Make a token for the phone</h2>\
             <form method=\"POST\" action=\"/photos\">{csrf}{}\
             <button type=\"submit\" class=\"button\">Create photo backup token</button></form>\
             <p class=\"field-help\">The token can only add photos to this phone's folder: it \
             cannot read, change or delete anything. Revoke it on <a href=\"/devices\">Devices</a> \
             if the phone is lost.</p></section>",
            html::field(
                "name",
                "Phone name",
                "text",
                "iPhone",
                "Photos go into Photos/ and this name. Use a different name for each phone.",
                true
            ),
        );
        let _ = writeln!(
            b,
            "<section class=\"card\"><h2>2. Ask Siri to build the Shortcut</h2>\
             <ol class=\"steps\">\
             <li>Copy all the text in the box below: tap it, then <strong>Select All</strong> \
             and <strong>Copy</strong>. It does not hold your token.</li>\
             <li>Open the <strong>Shortcuts</strong> app, tap <strong>+</strong>, and paste \
             the text into the box at the bottom that asks what the Shortcut should do.</li>\
             <li>Check what Siri made: <em>Find Photos</em> has no filters (remove any, such \
             as an empty <em>Album</em> one), the date in the <em>Text</em> action and \
             in the <em>X-Created</em> header say <em>ISO 8601</em>, and \
             <em>Get Item from List</em> takes its index from the second repeat.</li>\
             </ol><textarea class=\"siri-prompt\" readonly rows=\"24\" \
             aria-label=\"The Shortcut prompt\">{}</textarea></section>",
            esc(&siri_prompt(origin))
        );
        let _ = writeln!(
            b,
            "<section class=\"card\"><h2>3. Put the token in the Shortcut</h2>\
             <p>The Shortcut has two <em>Get Contents of URL</em> actions, and each has a \
             header named <em>Authorization</em> whose value reads \
             <code>{AUTH_PLACEHOLDER}</code>. In both:</p><ol class=\"steps\">\
             <li>Tap the arrow on the action to show its details, then open \
             <strong>Headers</strong>.</li>\
             <li>Tap the value next to <em>Authorization</em> and delete <strong>all</strong> \
             of it.</li>\
             <li>Paste the line you copied from the top of this page. The value now reads \
             <code>Bearer</code>, a space, and <code>hd1_</code> followed by the rest of the \
             token. Type nothing else.</li>\
             </ol><p>The Shortcut now holds this phone's token, so do not share the Shortcut \
             (an iCloud link to it includes the token). If it is shared by mistake, revoke \
             the token on <a href=\"/devices\">Devices</a> and make a new one.</p>\
             <p>The first action ends in <code>/photos/missing</code>; the second, inside \
             the last repeat, ends in <code>/photos/upload</code>. If one is missed, the \
             notice below says a request came without a usable token.</p></section>\n\
             <section class=\"card\"><h2>4. Start the first backup</h2><p>Plug the phone in \
             and tap the play button once. The first run goes through every photo and can \
             take hours; after that, the Shortcut runs by itself whenever the phone is \
             charging and sends only new photos. Check the Phones table below to see it \
             working.</p></section>"
        );
        let refused =
            self.photo_refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some((at, why)) = refused {
            let _ = writeln!(
                b,
                "<section class=\"card\"><h2>A request was refused</h2><p>{}: a request to the \
                 photo addresses had no usable token. {}</p></section>",
                when(at),
                esc(&why)
            );
        }
        let phones = self.phone_statuses(&s.user);
        if !phones.is_empty() {
            b.push_str(
                "<section class=\"card\"><h2>Phones</h2><div class=\"table-wrap\">\
                 <table class=\"data-table\"><thead><tr><th>Phone</th><th>Photos in the drive\
                 </th><th>Last photo received</th><th>Last problem</th></tr></thead><tbody>\n",
            );
            for p in phones {
                let last = p.last_ms.map_or_else(|| "none yet".to_owned(), when);
                let problem = p
                    .problem
                    .map_or_else(String::new, |(at, why)| format!("{}: {}", when(at), esc(&why)));
                let _ = writeln!(
                    b,
                    "<tr><td>{}</td><td>{}</td><td>{last}</td><td>{problem}</td></tr>",
                    esc(&p.name),
                    p.photos
                );
            }
            b.push_str("</tbody></table></div></section>\n");
        }
        b.push_str(
            "<section class=\"card\"><h2>Freeing space on the phone</h2><p>Nothing the \
             Shortcut sends can replace or delete anything in the drive, and deleting photos \
             from the phone afterwards changes nothing here. Once the table above shows as \
             many photos as the phone has, and no problem, the phone's photos are in the \
             drive.</p><p>The phone may send a converted copy, such as a JPEG for a HEIC \
             photo. Before deleting originals, open a few in \
             <a href=\"/files?path=Photos\">Files</a> to check they are what you expect.</p>\
             </section>\n",
        );
        self.page_with(s, "Photos", "photos", flashes, b)
    }

    /// `/api/v1/photos/...`, for a photo backup token only.
    pub(crate) fn photos_api(
        &self,
        req: &mut Request<'_, '_>,
        who: &Who,
        route: &str,
    ) -> Response<'static> {
        let Some((device_id, device)) = who.device.as_ref().filter(|_| who.photos_only()) else {
            return Response::text(
                403,
                "these addresses take a photo backup token; make one on /photos",
            );
        };
        let folder = match device_folder(device) {
            Ok(f) => f,
            Err(why) => return Response::text(403, &why),
        };
        let r = match (req.method, route) {
            (Method::Get | Method::Head, "photos/have") => {
                self.photos_have(req, &who.user, &folder)
            }
            (Method::Post, "photos/upload") => self.photos_upload(req, who, &folder),
            (Method::Post, "photos/missing") => self.photos_missing(req, &who.user, &folder),
            (_, "photos/have" | "photos/missing" | "photos/upload") => {
                return Response::text(405, "Method Not Allowed");
            }
            _ => return Response::text(404, "Not Found"),
        };
        match r {
            Ok(r) => {
                self.photo_ok(*device_id);
                r
            }
            Err((status, why)) => {
                self.photo_problem(*device_id, &why);
                // `/photos` keeps only the last problem, and the next success
                // clears it, so each failure also goes to the log. Quoted and
                // cut short: the headers are the phone's own text.
                let header = |name| req.header(name).unwrap_or("").chars().take(120).collect();
                let (name, created): (String, String) = (header("x-name"), header("x-created"));
                eprintln!(
                    "hd-server: WARNING: photo request failed: {status} {route} device {device_id} \
                     name {name:?} created {created:?}: {why:?}"
                );
                let mut r = Response::text(status, &why);
                if status != 400 {
                    // The body may be half read: do not reuse the connection.
                    r.close = true;
                }
                r
            }
        }
    }

    /// `GET /api/v1/photos/have`: `yes` when this phone's folder holds a
    /// photo with that name, taken at that second.
    fn photos_have(
        &self,
        req: &Request<'_, '_>,
        user: &str,
        folder: &str,
    ) -> Result<Response<'static>, (u16, String)> {
        let name = req.header("x-name").map_or("", str::trim);
        if name.is_empty() {
            return Err((400, "X-Name is missing: set it to the Repeat Item's Name".into()));
        }
        let created = created(req)?;
        let have = self.store.read(|st| {
            st.user(user).is_some_and(|ns| {
                ns.subtree(folder).any(|(path, e)| match &e.node {
                    Node::File { versions, .. } => versions.last().is_some_and(|v| {
                        v.mtime_ms.div_euclid(1000) == created
                            && same_photo(pathname::name(path), name)
                    }),
                    Node::Dir => false,
                })
            })
        });
        Ok(Response::text(200, if have { "yes" } else { "no" }))
    }

    /// `POST /api/v1/photos/missing`: which of the phone's photos, one
    /// `name|created` line each, the folder lacks, as line numbers.
    fn photos_missing(
        &self,
        req: &mut Request<'_, '_>,
        user: &str,
        folder: &str,
    ) -> Result<Response<'static>, (u16, String)> {
        let body = req.read_body(MAX_LIST).map_err(|e| match e {
            hd_http::BodyError::TooLarge => (413, "the list of photos is too long".to_owned()),
            hd_http::BodyError::Broken => (400, "the list of photos could not be read".to_owned()),
        })?;
        let text = String::from_utf8_lossy(&body);
        let now = timefmt::unix_ms();
        let photos: Vec<Option<(&str, i64)>> = text
            .lines()
            .map(|line| {
                let (name, created) = line.rsplit_once('|')?;
                let name = name.trim();
                if name.is_empty() {
                    return None;
                }
                Some((name, created_secs(created, now)?))
            })
            .collect();
        if !photos.is_empty() && photos.iter().all(Option::is_none) {
            return Err((
                400,
                "no line of the list is a photo: each is the Name, then |, then Date Created \
                 as ISO 8601 with the time included"
                    .into(),
            ));
        }
        // The folder is read once and looked up by second, so a large library
        // is not scanned once per photo. Each stored file satisfies at most
        // one phone photo so burst/same-second duplicates are never skipped.
        let missing = self.store.read(|st| {
            let mut held: HashMap<i64, Vec<(&str, bool)>> = HashMap::new();
            if let Some(ns) = st.user(user) {
                for (path, e) in ns.subtree(folder) {
                    if let Node::File { versions, .. } = &e.node
                        && let Some(v) = versions.last()
                    {
                        let second = v.mtime_ms.div_euclid(1000);
                        held.entry(second).or_default().push((pathname::name(path), false));
                    }
                }
            }
            let mut out = String::new();
            for (n, photo) in photos.iter().enumerate() {
                let have = photo.is_some_and(|(name, second)| {
                    held.get_mut(&second).is_some_and(|files| {
                        if let Some((_, used)) =
                            files.iter_mut().find(|(f, used)| !*used && same_photo(f, name))
                        {
                            *used = true;
                            true
                        } else {
                            false
                        }
                    })
                });
                if !have {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    let _ = write!(out, "{}", n + 1);
                }
            }
            out
        });
        Ok(Response::text(200, &missing))
    }

    /// `POST /api/v1/photos/upload`: the photo, as the body or a form's `file` field.
    fn photos_upload(
        &self,
        req: &mut Request<'_, '_>,
        who: &Who,
        folder: &str,
    ) -> Result<Response<'static>, (u16, String)> {
        let user = who.user.as_str();
        let created = created(req)?;
        let fallback = req.header("x-name").map_or("", str::trim).to_owned();
        let content_type = req.header("content-type").unwrap_or("").to_ascii_lowercase();
        let boundary = req.header("content-type").and_then(multipart::boundary);
        if boundary.is_none()
            && (content_type.starts_with("application/json")
                || content_type.starts_with("application/x-www-form-urlencoded")
                || content_type.starts_with("multipart/"))
        {
            let seen: String = req
                .header("content-type")
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect();
            return Err((
                415,
                format!(
                    "the photo must be a form with a File field named file, or the request \
                     body itself (Request Body: File); this request's Content-Type was {seen:?}"
                ),
            ));
        }
        let max = self.config.max_file;
        if req.body().declared_len().is_some_and(|n| n > max) {
            return Err((413, "the photo is larger than the server accepts".into()));
        }
        if let Some(why) = self.over_quota(user, req.body().declared_len().unwrap_or(0)) {
            return Err((507, why));
        }
        let provenance = Provenance {
            device: who.device_name(),
            mtime_ms: created.saturating_mul(1000),
            origin: Origin::Upload,
            created_ms: None,
            executable: Some(false),
        };
        let limit = max.min(self.write_limit(user));
        let Some(boundary) = boundary else {
            // The photo is the whole body (Request Body: File).
            if fallback.is_empty() {
                return Err((400, "X-Name is missing: set it to the Repeat Item's Name".into()));
            }
            let mut name = file_name(&fallback).map_err(|why| (400, why))?.to_owned();
            // The Shortcuts app's Name has no extension, so the body's own
            // type gives it one. Keep the component within MAX_COMPONENT.
            if let Some(ext) = extension_for(&content_type).filter(|_| !has_extension(&name)) {
                let room = pathname::MAX_COMPONENT.saturating_sub(ext.len() + 1);
                if name.len() > room {
                    let mut cut = room;
                    while !name.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    name.truncate(cut);
                }
                name.push('.');
                name.push_str(ext);
            }
            return self.store_photo(user, folder, &name, req.body(), limit, max, &provenance);
        };
        let body = req.body();
        let mut parts = Multipart::new(body, &boundary);
        loop {
            let part = match parts.next_part() {
                Ok(Some(p)) => p,
                Ok(None) => {
                    return Err((400, "the form has no File field named file".into()));
                }
                Err(e) => return Err((400, format!("the form could not be read: {e}"))),
            };
            if part.name != "file" {
                if let Err(e) = parts.text(64 * 1024) {
                    return Err((400, format!("the form could not be read: {e}")));
                }
                continue;
            }
            let sent = part.filename.filter(|f| !f.trim().is_empty()).unwrap_or(fallback);
            let name = file_name(&sent).map_err(|why| (400, why))?.to_owned();
            return self.store_photo(user, folder, &name, &mut parts, limit, max, &provenance);
        }
    }

    /// Stores one photo from `data` under `folder`, as a new file only.
    #[allow(clippy::too_many_arguments)]
    fn store_photo(
        &self,
        user: &str,
        folder: &str,
        name: &str,
        data: &mut dyn std::io::Read,
        limit: u64,
        max: u64,
        provenance: &Provenance,
    ) -> Result<Response<'static>, (u16, String)> {
        let mut path = pathname::join(folder, name);
        // Another photo already has this name (phones reuse them, and the
        // Shortcuts app calls every edited photo "RenderedImage"): put the
        // time this one was taken in its name, so the two are told apart.
        let taken = self.store.read(|st| {
            st.user(user)
                .and_then(|ns| ns.get(&path))
                .and_then(|e| e.node.current().map(|v| v.mtime_ms))
        });
        if taken.is_some_and(|ms| ms.div_euclid(1000) != provenance.mtime_ms.div_euclid(1000)) {
            let t = timefmt::rfc3339_millis(provenance.mtime_ms.div_euclid(1000), 0);
            let label = format!("{} {}{}{}", &t[..10], &t[11..13], &t[14..16], &t[17..19]);
            path = pathname::suffixed_name(&path, &label);
        }
        let result = self.store.write_file(user, &path, Base::Absent, data, limit, provenance);
        let c = match result {
            Ok(c) => c,
            Err(e) if e.message().contains("larger than the size limit") && limit < max => {
                return Err((507, self.quota_message(user)));
            }
            Err(e) if e.message().contains("larger than the size limit") => {
                return Err((413, "the photo is larger than the server accepts".into()));
            }
            Err(e) => return Err((500, format!("{name} was not stored: {}", e.message()))),
        };
        let status = if c.unchanged {
            "unchanged"
        } else if c.conflict {
            "copy"
        } else {
            "uploaded"
        };
        Ok(Response::text(200, &format!("{status} {}", c.path)))
    }
}

/// Whether `name` ends in a dot and one to five letters or digits.
fn has_extension(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && (1..=5).contains(&ext.len())
            && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    })
}

/// The extension a phone's photo or video type is kept under, as the phone
/// writes it, for a lowercase `Content-Type`.
fn extension_for(content_type: &str) -> Option<&'static str> {
    let kind = content_type.split(';').next()?.trim();
    Some(match kind {
        "image/heic" | "image/heif" => "HEIC",
        "image/jpeg" | "image/jpg" => "JPG",
        "image/png" => "PNG",
        "image/gif" => "GIF",
        "image/tiff" => "TIFF",
        "image/webp" => "WEBP",
        "image/dng" | "image/x-adobe-dng" => "DNG",
        "video/quicktime" => "MOV",
        "video/mp4" => "MP4",
        "video/x-m4v" => "M4V",
        _ => return None,
    })
}

/// The `X-Created` header, in seconds.
fn created(req: &Request<'_, '_>) -> Result<i64, (u16, String)> {
    let Some(text) = req.header("x-created") else {
        return Err((400, "X-Created is missing: set it to the Repeat Item's Date Created".into()));
    };
    created_secs(text, timefmt::unix_ms()).ok_or_else(|| {
        (
            400,
            format!(
                "X-Created is not a date homedrive can read ({:?}): format it as ISO 8601 \
                 with the time included",
                text.chars().take(40).collect::<String>()
            ),
        )
    })
}

/// A time for the page, in UTC.
fn when(ms: i64) -> String {
    let t = timefmt::rfc3339_millis(ms.div_euclid(1000), 0);
    format!("{} {} UTC", &t[..10], &t[11..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names() {
        assert_eq!(device_folder("iPhone").unwrap(), "Photos/iPhone");
        assert_eq!(device_folder("Matt's iPhone 15").unwrap(), "Photos/Matt's iPhone 15");
        for bad in ["", " iPhone", "iPhone ", "a/b", "..", ".", "con", "x\u{0}", "a\nb"] {
            assert!(device_folder(bad).is_err(), "{bad:?} was accepted");
        }
        assert!(device_folder(&"x".repeat(65)).is_err());
    }

    #[test]
    fn a_name_without_an_extension_gets_its_types() {
        assert!(has_extension("IMG_0001.HEIC"));
        assert!(!has_extension("IMG_0001"));
        assert!(!has_extension("59139756841__24A381B6-FFCC-4226-8A86-58881C9CA8B9"));
        assert!(!has_extension(".hidden"));
        assert_eq!(extension_for("image/heic"), Some("HEIC"));
        assert_eq!(extension_for("video/quicktime; x=y"), Some("MOV"));
        assert_eq!(extension_for("application/octet-stream"), None);
    }

    #[test]
    fn names_and_times() {
        assert!(same_photo("IMG_0001.HEIC", "IMG_0001"));
        assert!(same_photo("IMG_0001.HEIC", "IMG_0001.HEIC"));
        assert!(same_photo("IMG_0001.JPG", "IMG_0001.HEIC"));
        assert!(!same_photo("IMG_0001.HEIC", "IMG_0001.MOV"));
        assert!(!same_photo("IMG_0001.DNG", "IMG_0001.JPG"));
        assert!(!same_photo("photo.1", "photo.2"));
        assert!(same_photo("a.123456.JPG", "a.123456"));
        assert!(same_photo("IMG_0001 (conflict iPhone 1 2026-11-27 10.15.30).HEIC", "IMG_0001"));
        assert!(!same_photo("IMG_00011.HEIC", "IMG_0001"));
        assert!(!same_photo("IMG_0001 (restored).HEIC", "IMG_0001"));
        assert!(same_photo("RenderedImage (2026-11-20 140000).JPG", "RenderedImage"));
        assert!(!same_photo("RenderedImage (2026-11-20 14000).JPG", "RenderedImage"));
        let now = 1_800_000_000_000;
        assert_eq!(created_secs("2026-11-27T10:15:30-05:00", now), Some(1_795_792_530));
        assert_eq!(created_secs("2026-11-27T15:15:30Z", now), Some(1_795_792_530));
        assert_eq!(created_secs("1795792530", now), Some(1_795_792_530));
        assert_eq!(created_secs("1969-07-20T20:17:40Z", now), Some(-14_182_940));
        assert_eq!(created_secs("0", now), None);
        assert_eq!(created_secs("27 Nov 2026 at 10:15", now), None);
        assert_eq!(created_secs("1900000000", now), None);
    }

    #[test]
    fn the_prompt_names_this_server_and_never_a_token() {
        let p = siri_prompt("https://drive.example.lan");
        assert!(p.contains("URL: https://drive.example.lan/api/v1/photos/missing"));
        assert!(p.contains("URL: https://drive.example.lan/api/v1/photos/upload"));
        assert_eq!(p.matches("Authorization: PASTE-AUTHORIZATION-HERE").count(), 2);
        assert!(!p.contains("hd1_"));
        assert!(p.contains("Get Item from List"));
        assert!(p.contains("Request Body: File"));
        assert!(p.contains("Do not use Form or JSON"));
        assert!(p.contains("Add no filters at all"));
    }
}
