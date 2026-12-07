//! Photo backup from an iPhone Shortcut: the token `/photos` makes, the two
//! endpoints it may use, and everything else it may not.

#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::map_unwrap_or,
    clippy::format_collect,
    clippy::cast_possible_truncation
)]

mod common;

use std::net::SocketAddr;

use common::{ALICE_PW, Reply, basic, bearer, request};

fn cookie(r: &Reply, name: &str) -> String {
    r.head
        .split("\r\n")
        .filter_map(|l| l.strip_prefix("Set-Cookie: "))
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .map(|c| c.split(';').next().unwrap().to_owned())
        .unwrap_or_else(|| panic!("no {name} cookie in {}", r.head))
}

fn attr(html: &str, name: &str) -> String {
    let key = format!("{name}=\"");
    let at = html.find(&key).unwrap_or_else(|| panic!("no {name} in {html}")) + key.len();
    html[at..at + html[at..].find('"').unwrap()].to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha(data: &[u8]) -> String {
    hex(&hd_crypto::sha256(data).unwrap())
}

/// A signed-in browser.
struct Browser {
    addr: SocketAddr,
    session: String,
}

impl Browser {
    fn sign_in(addr: SocketAddr) -> Self {
        let form = request(addr, "GET", "/login", &[], b"");
        let nonce = cookie(&form, "hd_login");
        let token = attr(&form.text(), "name=\"csrf_token\" value");
        let body = format!(
            "csrf_token={token}&username=alice&password={}",
            hd_http::percent_encode(ALICE_PW)
        );
        let r = request(
            addr,
            "POST",
            "/login",
            &[
                ("Cookie", &format!("hd_login={nonce}")),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body.as_bytes(),
        );
        assert_eq!(r.status, 303, "{}", r.text());
        Self { addr, session: cookie(&r, "hd_session") }
    }

    fn get(&self, path: &str) -> Reply {
        request(self.addr, "GET", path, &[("Cookie", &format!("hd_session={}", self.session))], b"")
    }

    /// Submits the photos page's form: the page's answer.
    fn make_token(&self, name: &str) -> Reply {
        let page = self.get("/photos");
        assert_eq!(page.status, 200, "{}", page.text());
        let csrf = attr(&page.text(), "name=\"csrf_token\" value");
        let body = format!("csrf_token={csrf}&name={}", hd_http::percent_encode(name));
        request(
            self.addr,
            "POST",
            "/photos",
            &[
                ("Cookie", &format!("hd_session={}", self.session)),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Origin", "http://test"),
            ],
            body.as_bytes(),
        )
    }

    /// A phone's token, from the prompt the photos page shows once.
    fn phone(&self, name: &str) -> Phone {
        let r = self.make_token(name);
        assert_eq!(r.status, 200, "{}", r.text());
        let text = r.text();
        let value = attr(&text, "class=\"setup-token\" readonly value");
        let token = value.strip_prefix("Bearer ").unwrap_or_else(|| panic!("{value}")).to_owned();
        assert!(token.starts_with("hd1_"), "{token}");
        Phone { addr: self.addr, token }
    }
}

const T1: &str = "2026-11-20T09:00:00-05:00";
const T2: &str = "2026-11-21T09:00:00-05:00";

/// What the Shortcut does, request by request.
struct Phone {
    addr: SocketAddr,
    token: String,
}

impl Phone {
    fn ask(&self, name: &str, created: &str) -> Reply {
        let auth = bearer(&self.token);
        request(
            self.addr,
            "GET",
            "/api/v1/photos/have",
            &[("Authorization", &auth), ("X-Name", name), ("X-Created", created)],
            b"",
        )
    }

    fn have(&self, name: &str, created: &str) -> bool {
        let r = self.ask(name, created);
        assert_eq!(r.status, 200, "{}", r.text());
        match r.text().as_str() {
            "yes" => true,
            "no" => false,
            other => panic!("{other}"),
        }
    }

    /// The upload as the Shortcuts app sends it: a form with the photo in
    /// `file`, named by the phone (or by X-Name when `filename` is None).
    fn upload(&self, filename: Option<&str>, created: &str, data: &[u8]) -> Reply {
        let mut body = b"--XyZ\r\n".to_vec();
        match filename {
            Some(f) => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"file\"; filename=\"{f}\"\r\n")
                    .as_bytes(),
            ),
            None => body.extend_from_slice(b"Content-Disposition: form-data; name=\"file\"\r\n"),
        }
        body.extend_from_slice(b"Content-Type: image/heic\r\n\r\n");
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n--XyZ--\r\n");
        let auth = bearer(&self.token);
        let stem = filename.map_or("IMG_FALLBACK", |f| f.split('.').next().unwrap());
        request(
            self.addr,
            "POST",
            "/api/v1/photos/upload",
            &[
                ("Authorization", &auth),
                ("X-Name", stem),
                ("X-Created", created),
                ("Content-Type", "multipart/form-data; boundary=XyZ"),
            ],
            &body,
        )
    }

    /// One photo as the Shortcut handles it: "have", or the upload's status.
    fn back_up(&self, name: &str, created: &str, data: &[u8]) -> String {
        if self.have(name.split('.').next().unwrap(), created) {
            return "have".into();
        }
        let r = self.upload(Some(name), created, data);
        assert_eq!(r.status, 200, "{name}: {}", r.text());
        r.text().split(' ').next().unwrap().to_owned()
    }
}

/// Every file under `Photos/`: (path, current content, versions held).
fn photos_in_drive(app: &hd_server::App) -> Vec<(String, [u8; 32], usize)> {
    app.store.read(|st| {
        st.user("alice").map_or_else(Vec::new, |ns| {
            ns.subtree("Photos")
                .filter_map(|(p, e)| match &e.node {
                    hd_store::model::Node::File { versions, .. } => {
                        Some((p.clone(), versions.last().unwrap().sha256, versions.len()))
                    }
                    hd_store::model::Node::Dir => None,
                })
                .collect()
        })
    })
}

fn download(addr: SocketAddr, path: &str) -> Reply {
    request(
        addr,
        "GET",
        &format!(
            "/dav/alice/{}",
            path.split('/').map(hd_http::percent_encode).collect::<Vec<_>>().join("/")
        ),
        &[("Authorization", &basic("alice", ALICE_PW))],
        b"",
    )
}

#[test]
fn the_page_makes_a_photo_token_and_a_prompt_for_siri() {
    let s = common::start("photos-page");
    let web = Browser::sign_in(s.addr);
    let page = web.get("/photos");
    assert_eq!(page.status, 200);
    let text = page.text();
    // The prompt is always there, with this server's addresses and no
    // token: the token is pasted into the built Shortcut.
    let prompt = &text[text.find("class=\"siri-prompt\"").unwrap()..];
    assert!(prompt.contains("URL: http://test/api/v1/photos/missing"), "{prompt}");
    assert!(prompt.contains("URL: http://test/api/v1/photos/upload"), "{prompt}");
    assert_eq!(prompt.matches("Authorization: PASTE-AUTHORIZATION-HERE").count(), 2, "{prompt}");
    assert!(text.contains("3. Put the token in the Shortcut"));
    assert!(text.contains("do not share the Shortcut"));
    assert!(!text.contains("setup-token"), "no token yet");
    assert!(!text.contains("<script"));
    let policy = page.header("Content-Security-Policy").unwrap();
    assert!(policy.contains("default-src 'none'") && !policy.contains("script-src"), "{policy}");
    assert_eq!(request(s.addr, "GET", "/static/photos.js", &[], b"").status, 404);

    let made = web.make_token("iPhone");
    assert_eq!(made.status, 200);
    let text = made.text();
    // The whole Authorization value, once (the word Bearer, a space and the
    // token, so there is nothing to keep or type), apart from the prompt,
    // which still holds none.
    let value = attr(&text, "class=\"setup-token\" readonly value");
    let token = value.strip_prefix("Bearer hd1_").unwrap_or_else(|| panic!("{value}"));
    assert_eq!(text.matches(token).count(), 1);
    let token = format!("hd1_{token}");
    let prompt = &text[text.find("class=\"siri-prompt\"").unwrap()..];
    assert!(!prompt[..prompt.find("</textarea>").unwrap()].contains("hd1_"));
    let devices = web.get("/devices").text();
    assert!(devices.contains("iPhone <span class=\"badge\">photo backup only</span>"), "{devices}");
    // The phone is listed, with nothing received yet; the token is not
    // shown again.
    let later = web.get("/photos").text();
    assert!(later.contains("<td>iPhone</td><td>0</td><td>none yet</td>"), "{later}");
    assert!(!later.contains(&token));

    // A second token with the same name would share the folder: refused,
    // as are names that are not one folder name.
    for bad in ["iPhone", "a/b", "..", " ", "con"] {
        let r = web.make_token(bad);
        assert_eq!(r.status, 200);
        assert!(!r.text().contains("setup-token"), "{bad:?} made a token");
    }
    let count = s.app.store.read(|st| st.user("alice").unwrap().devices.len());
    assert_eq!(count, 1);

    // The form is a form like any other: no session, or another site, and
    // nothing is made.
    let r = request(s.addr, "POST", "/photos", &[], b"name=iPad");
    assert_eq!(r.status, 403);
    let r = request(
        s.addr,
        "POST",
        "/photos",
        &[
            ("Cookie", &format!("hd_session={}", web.session)),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Origin", "https://elsewhere.example"),
        ],
        b"csrf_token=x&name=iPad",
    );
    assert_eq!(r.status, 403);
    let count = s.app.store.read(|st| st.user("alice").unwrap().devices.len());
    assert_eq!(count, 1);
}

#[test]
fn photos_are_added_once_and_never_replace_one_another() {
    let s = common::start("photos-add");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");

    let photo = b"a HEIC photo".to_vec();
    assert_eq!(phone.back_up("IMG_0001.HEIC", T1, &photo), "uploaded");
    // Run again: the server has it, and nothing is sent.
    assert_eq!(phone.back_up("IMG_0001.HEIC", T1, &photo), "have");
    // With or without the extension, it is the same photo.
    assert!(phone.have("IMG_0001.HEIC", T1));
    assert!(phone.have("IMG_0001", "2026-11-20T14:00:00Z"));
    // Sent anyway (a run cut off after the upload): nothing added.
    let r = phone.upload(Some("IMG_0001.HEIC"), T1, &photo);
    assert_eq!(r.status, 200);
    assert!(r.text().starts_with("unchanged "), "{}", r.text());

    // A different photo with a reused name, taken at another time, is kept
    // beside the first, and counts as backed up from then on.
    let other = b"a different photo, same name".to_vec();
    assert!(!phone.have("IMG_0001", T2));
    assert_eq!(phone.back_up("IMG_0001.HEIC", T2, &other), "uploaded");
    assert!(phone.have("IMG_0001", T2));
    assert_eq!(download(s.addr, "Photos/iPhone/IMG_0001.HEIC").body, photo);
    // It is named for the time it was taken, not as a conflict.
    let dated = "Photos/iPhone/IMG_0001 (2026-11-21 140000).HEIC";
    assert_eq!(download(s.addr, dated).body, other);
    // Sent again after a cut-off run: still one copy.
    let r = phone.upload(Some("IMG_0001.HEIC"), T2, &other);
    assert!(r.text().starts_with("unchanged "), "{}", r.text());
    // The edited photos all share one name.
    assert_eq!(phone.back_up("RenderedImage", T1, b"edit 1"), "uploaded");
    assert_eq!(phone.back_up("RenderedImage", T2, b"edit 2"), "uploaded");
    assert!(phone.have("RenderedImage", T1) && phone.have("RenderedImage", T2));
    assert!(!photos_in_drive(&s.app).iter().any(|(p, ..)| p.contains("(conflict ")));

    // The time the photo was taken is the file's time.
    let mtime = s.app.store.read(|st| {
        st.user("alice")
            .unwrap()
            .get("Photos/iPhone/IMG_0001.HEIC")
            .unwrap()
            .node
            .current()
            .unwrap()
            .mtime_ms
    });
    assert_eq!(mtime, 1_795_183_200_000);

    // A form part without a file name takes the name from X-Name.
    let r = phone.upload(None, T2, b"unnamed");
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().ends_with("Photos/iPhone/IMG_FALLBACK"), "{}", r.text());

    // A second phone has its own folder.
    let ipad = web.phone("iPad");
    assert!(!ipad.have("IMG_0001", T1));
    assert_eq!(ipad.back_up("IMG_0001.HEIC", T1, &photo), "uploaded");
    let paths: Vec<String> = photos_in_drive(&s.app).into_iter().map(|(p, ..)| p).collect();
    assert!(paths.contains(&"Photos/iPad/IMG_0001.HEIC".to_owned()), "{paths:?}");
    // Every file has exactly one version: nothing was ever replaced.
    assert!(photos_in_drive(&s.app).iter().all(|(_, _, n)| *n == 1));
    // A long video in one request.
    let video: Vec<u8> =
        (0..9_000_000_u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    assert_eq!(phone.back_up("IMG_0004.MOV", T2, &video), "uploaded");
    assert_eq!(sha(&download(s.addr, "Photos/iPhone/IMG_0004.MOV").body), sha(&video));
    // The page counts what each phone sent.
    let page = web.get("/photos").text();
    assert!(page.contains("<td>iPhone</td><td>6</td>"), "{page}");
    assert!(page.contains("<td>iPad</td><td>1</td>"), "{page}");
}

/// The token can add photos to its own folder, and do nothing else
/// anywhere: not read, list, move, trash, register devices, or sign in to
/// the web pages.
#[test]
fn a_photo_token_can_only_add_photos() {
    let s = common::start("photos-scope");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    assert_eq!(phone.back_up("IMG_0001.HEIC", T1, b"photo"), "uploaded");
    let auth = bearer(&phone.token);
    let as_basic = basic("alice", &phone.token);
    let refused: &[(&str, &str, &[u8])] = &[
        ("GET", "/api/v1/whoami", b""),
        ("GET", "/api/v1/tree?path=", b""),
        ("GET", "/api/v1/changes?since=0", b""),
        ("GET", "/api/v1/devices", b""),
        ("POST", "/api/v1/devices", br#"{"name":"laptop"}"#),
        ("POST", "/api/v1/trash", br#"{"path":"Photos/iPhone/IMG_0001.HEIC"}"#),
        ("POST", "/api/v1/move", br#"{"from":"Photos","to":"Elsewhere"}"#),
        ("POST", "/api/v1/mkdir", br#"{"path":"x"}"#),
        ("GET", "/api/v1/versions?path=Photos/iPhone/IMG_0001.HEIC", b""),
        ("GET", "/dav/alice/Photos/iPhone/IMG_0001.HEIC", b""),
        ("PROPFIND", "/dav/alice/", b""),
        ("PUT", "/dav/alice/Photos/iPhone/IMG_0001.HEIC", b"replaced"),
        ("DELETE", "/dav/alice/Photos/iPhone/IMG_0001.HEIC", b""),
        ("MOVE", "/dav/alice/Photos", b""),
    ];
    for (method, target, body) in refused {
        for a in [&auth, &as_basic] {
            let r = request(s.addr, method, target, &[("Authorization", a)], body);
            assert_eq!(r.status, 403, "{method} {target}: {} {}", r.status, r.text());
        }
    }
    // The web pages take a session, which a token never gets.
    let r = request(s.addr, "GET", "/files", &[("Authorization", &auth)], b"");
    assert!(matches!(r.status, 302 | 303), "{}", r.status);
    // Nothing changed.
    assert_eq!(photos_in_drive(&s.app).len(), 1);
    assert_eq!(download(s.addr, "Photos/iPhone/IMG_0001.HEIC").body, b"photo");
    assert_eq!(s.app.store.read(|st| st.user("alice").unwrap().devices.len()), 1);

    // The endpoints take only a photo token: not the password, and not a
    // full device token.
    let ask = |a: &str| {
        request(
            s.addr,
            "GET",
            "/api/v1/photos/have",
            &[("Authorization", a), ("X-Name", "IMG_0001"), ("X-Created", T1)],
            b"",
        )
    };
    assert_eq!(ask(&basic("alice", ALICE_PW)).status, 403);
    let full = request(
        s.addr,
        "POST",
        "/api/v1/devices",
        &[("Authorization", &basic("alice", ALICE_PW))],
        br#"{"name":"laptop"}"#,
    );
    assert_eq!(full.status, 201, "{}", full.text());
    let full =
        full.json().get("token").and_then(hd_common::json::Value::as_str).unwrap().to_owned();
    assert_eq!(ask(&bearer(&full)).status, 403);
    // A revoked token is refused outright.
    let id = s.app.store.read(|st| {
        st.user("alice").unwrap().devices.values().find(|d| d.name == "iPhone").unwrap().id
    });
    let page = web.get("/devices");
    let csrf = attr(&page.text(), "name=\"csrf_token\" value");
    let r = request(
        s.addr,
        "POST",
        "/devices/revoke",
        &[
            ("Cookie", &format!("hd_session={}", web.session)),
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Origin", "http://test"),
        ],
        format!("csrf_token={csrf}&id={id}").as_bytes(),
    );
    assert_eq!(r.status, 200);
    assert_eq!(ask(&auth).status, 401);
}

/// One response off a connection that stays open: (status, body).
fn read_response(r: &mut impl std::io::BufRead) -> (u16, String) {
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 "), "no response: {line:?}");
    let status = line[9..12].parse().unwrap();
    let mut length = 0;
    loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        if line == "\r\n" {
            break;
        }
        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = v.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    std::io::Read::read_exact(r, &mut body).unwrap();
    (status, String::from_utf8(body).unwrap())
}

/// Traefik forwards a phone's request as a plain HTTP/1.1 request on a
/// connection it keeps open: a GET has no Content-Length, and the forwarding
/// headers pile up. Several in a row, a check, a check, an upload and a
/// check, are all answered, none left waiting for the phone to time out.
#[test]
fn a_proxied_phone_is_answered_on_a_kept_alive_connection() {
    use std::io::Write;
    let s = common::start("photos-proxied");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    let conn = std::net::TcpStream::connect(s.addr).unwrap();
    conn.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    let mut out = conn.try_clone().unwrap();
    let mut reader = std::io::BufReader::new(conn);
    let forwarded = "X-Forwarded-For: 192.168.1.50\r\nX-Forwarded-Host: drive.example.lan\r\n\
                     X-Forwarded-Port: 443\r\nX-Forwarded-Proto: https\r\n\
                     X-Forwarded-Server: abc123\r\nX-Real-Ip: 192.168.1.50\r\n";
    let have = format!(
        "GET /api/v1/photos/have HTTP/1.1\r\nHost: 172.16.1.66:8080\r\n\
         User-Agent: Shortcuts/1300 CFNetwork/1568\r\nAccept: */*\r\n\
         Accept-Encoding: gzip\r\nAuthorization: Bearer {}\r\nX-Name: IMG_0001\r\n\
         X-Created: {T1}\r\n{forwarded}\r\n",
        phone.token
    );
    for _ in 0..2 {
        out.write_all(have.as_bytes()).unwrap();
        assert_eq!(read_response(&mut reader), (200, "no".to_owned()));
    }
    let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"file\"; \
                 filename=\"IMG_0001.HEIC\"\r\nContent-Type: image/heic\r\n\r\n\
                 a photo\r\n--XyZ--\r\n";
    let upload = format!(
        "POST /api/v1/photos/upload HTTP/1.1\r\nHost: 172.16.1.66:8080\r\n\
         User-Agent: Shortcuts/1300 CFNetwork/1568\r\nAccept: */*\r\n\
         Accept-Encoding: gzip\r\nAuthorization: Bearer {}\r\nX-Name: IMG_0001\r\n\
         X-Created: {T1}\r\nContent-Type: multipart/form-data; boundary=XyZ\r\n\
         Content-Length: {}\r\n{forwarded}\r\n",
        phone.token,
        body.len()
    );
    out.write_all(upload.as_bytes()).unwrap();
    out.write_all(body).unwrap();
    let (status, text) = read_response(&mut reader);
    assert_eq!(status, 200, "{text}");
    assert!(text.starts_with("uploaded "), "{text}");
    out.write_all(have.as_bytes()).unwrap();
    assert_eq!(read_response(&mut reader), (200, "yes".to_owned()));
}

/// The mistake that cost an hour on a real phone: the Authorization header
/// pasted over with just the token, no Bearer. It works, and a request with
/// no usable token is explained on the page.
#[test]
fn a_bare_token_works_and_a_missing_one_is_explained() {
    let s = common::start("photos-bare-token");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    let ask = |authorization: Option<&str>| {
        let mut h = vec![("X-Name", "IMG_0001"), ("X-Created", T1)];
        if let Some(a) = authorization {
            h.push(("Authorization", a));
        }
        request(s.addr, "GET", "/api/v1/photos/have", &h, b"")
    };
    let page = || web.get("/photos").text();
    assert!(!page().contains("A request was refused"));

    // No header at all (what the phone sent): 28 bytes, "sign in required".
    let r = ask(None);
    assert_eq!(r.status, 401);
    assert_eq!(r.body.len(), 28, "{}", r.text());
    assert!(page().contains("No Authorization header arrived"), "{}", page());
    // A scheme that is not Bearer, and a token that is not one.
    assert_eq!(ask(Some("Token hd1_abc")).status, 401);
    assert!(page().contains("not Bearer followed by the token"), "{}", page());
    assert_eq!(ask(Some("Bearer hd1_1_00")).status, 401);
    assert!(page().contains("The token after Bearer was not recognized"), "{}", page());
    assert_eq!(ask(Some("hd1_1_00")).status, 401);
    assert!(page().contains("The token was not recognized"), "{}", page());

    // The token alone, as pasted over the whole value, and the proper
    // Bearer form, both work; a working token clears the notice.
    let bare = ask(Some(&phone.token));
    assert_eq!((bare.status, bare.text().as_str()), (200, "no"));
    assert!(!page().contains("A request was refused"), "{}", page());
    assert_eq!(ask(Some(&bearer(&phone.token))).text(), "no");
    assert_eq!(ask(Some(&format!("bearer   {}  ", phone.token))).text(), "no");
}

/// A misconfigured Shortcut is told what is wrong, the page shows it, and
/// nothing it sends is counted as backed up.
#[test]
fn mistakes_are_explained_and_shown_on_the_page() {
    let s = common::start("photos-checks");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    let auth = bearer(&phone.token);
    let ask = |headers: &[(&str, &str)]| {
        let mut h = vec![("Authorization", auth.as_str())];
        h.extend_from_slice(headers);
        request(s.addr, "GET", "/api/v1/photos/have", &h, b"")
    };
    assert_eq!(ask(&[("X-Created", T1)]).status, 400);
    assert_eq!(ask(&[("X-Name", "IMG_0001")]).status, 400);
    // The Shortcuts app's default date format, which differs by language.
    let r = ask(&[("X-Name", "IMG_0001"), ("X-Created", "20 Nov 2026 at 09:00")]);
    assert_eq!(r.status, 400);
    assert!(r.text().contains("ISO 8601"), "{}", r.text());
    let page = web.get("/photos").text();
    assert!(page.contains("X-Created is not a date homedrive can read"), "{page}");
    // A time the photo cannot have.
    assert_eq!(ask(&[("X-Name", "IMG_0001"), ("X-Created", "2999-01-01T00:00:00Z")]).status, 400);

    // Not a form, a form without the file, and a name that is not one.
    let r = request(
        s.addr,
        "POST",
        "/api/v1/photos/upload",
        &[("Authorization", &auth), ("X-Created", T1), ("Content-Type", "application/json")],
        b"{}",
    );
    assert_eq!(r.status, 415);
    assert!(r.text().contains("Request Body: File"), "{}", r.text());
    assert!(r.text().contains("application/json"), "{}", r.text());
    // A raw body (Request Body: File) is the photo, named by X-Name.
    let r = request(
        s.addr,
        "POST",
        "/api/v1/photos/upload",
        &[("Authorization", &auth), ("X-Created", T1), ("Content-Type", "image/heic")],
        b"raw bytes",
    );
    assert_eq!(r.status, 400);
    assert!(r.text().contains("X-Name is missing"), "{}", r.text());
    let r = request(
        s.addr,
        "POST",
        "/api/v1/photos/upload",
        &[
            ("Authorization", &auth),
            ("X-Name", "IMG_0042.HEIC"),
            ("X-Created", T1),
            ("Content-Type", "image/heic"),
        ],
        b"raw bytes",
    );
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().ends_with(" Photos/iPhone/IMG_0042.HEIC"), "{}", r.text());
    assert!(
        photos_in_drive(&s.app).iter().any(|(p, _, n)| p.ends_with("IMG_0042.HEIC") && *n == 1)
    );
    // The Shortcuts app's Name has no extension; the body's type gives one.
    for (name, kind, want) in [
        ("IMG_0043", "image/heic", "IMG_0043.HEIC"),
        ("IMG_0044", "video/quicktime", "IMG_0044.MOV"),
        ("59139756841__24A381B6", "image/jpeg", "59139756841__24A381B6.JPG"),
        ("IMG_0045", "application/octet-stream", "IMG_0045"),
    ] {
        let r = request(
            s.addr,
            "POST",
            "/api/v1/photos/upload",
            &[
                ("Authorization", &auth),
                ("X-Name", name),
                ("X-Created", T1),
                ("Content-Type", kind),
            ],
            name.as_bytes(),
        );
        assert_eq!(r.status, 200, "{}", r.text());
        assert!(r.text().ends_with(&format!(" Photos/iPhone/{want}")), "{}", r.text());
    }
    let r = request(
        s.addr,
        "POST",
        "/api/v1/photos/upload",
        &[
            ("Authorization", &auth),
            ("X-Created", T1),
            ("Content-Type", "multipart/form-data; boundary=XyZ"),
        ],
        b"--XyZ\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nx\r\n--XyZ--\r\n",
    );
    assert_eq!(r.status, 400);
    assert_eq!(phone.upload(Some(".."), T1, b"photo").status, 400);
    // A name with folders in it keeps only its last part, in this phone's
    // folder.
    let r = phone.upload(Some("../Documents/IMG_0009.HEIC"), T1, b"photo 9");
    assert_eq!(r.status, 200, "{}", r.text());
    assert!(r.text().ends_with(" Photos/iPhone/IMG_0009.HEIC"), "{}", r.text());

    // Methods and addresses.
    let r = request(s.addr, "GET", "/api/v1/photos/upload", &[("Authorization", &auth)], b"");
    assert_eq!(r.status, 405);
    let r = request(s.addr, "POST", "/api/v1/photos/other", &[("Authorization", &auth)], b"");
    assert_eq!(r.status, 404);
    let r =
        request(s.addr, "GET", "/api/v1/photos/have", &[("X-Name", "x"), ("X-Created", T1)], b"");
    assert_eq!(r.status, 401);

    // Once a request works, the page no longer shows a problem.
    assert_eq!(phone.back_up("IMG_0001.HEIC", T1, b"photo"), "uploaded");
    let page = web.get("/photos").text();
    assert!(!page.contains("is not a date"), "{page}");
    assert!(page.contains("<td>iPhone</td><td>7</td>"), "{page}");
}

/// The usual way to use it: back up, then delete the photos from the
/// phone to free space, and later back up what the phone has then. The
/// Shortcut never compares the phone with the drive, so nothing the phone
/// no longer has is touched: not trashed, replaced, or given a new version,
/// and still there after retention and garbage collection.
#[test]
fn photos_deleted_from_the_phone_stay_in_the_drive() {
    let s = common::start("photos-phone-deletes");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    let video: Vec<u8> = (0..5_000_000_u32).map(|i| (i % 241) as u8).collect();
    let first: Vec<(&str, &str, Vec<u8>)> = vec![
        ("IMG_0001.HEIC", T1, b"first photo".to_vec()),
        ("IMG_0002.HEIC", T1, b"second photo".to_vec()),
        ("IMG_0003.HEIC", T1, b"third photo".to_vec()),
        ("IMG_0004.MOV", T1, video),
    ];
    for (name, at, data) in &first {
        assert_eq!(phone.back_up(name, at, data), "uploaded");
    }
    let before = photos_in_drive(&s.app);
    assert_eq!(before.len(), 4);

    // The phone deleted all but the third, then took new photos, one of
    // them reusing a deleted photo's name (phones count up again).
    let later: Vec<(&str, &str, Vec<u8>)> = vec![
        ("IMG_0003.HEIC", T1, b"third photo".to_vec()),
        ("IMG_0005.HEIC", T2, b"fifth photo".to_vec()),
        ("IMG_0001.HEIC", T2, b"a new photo with an old name".to_vec()),
    ];
    let got: Vec<String> =
        later.iter().map(|(name, at, data)| phone.back_up(name, at, data)).collect();
    assert_eq!(got, ["have", "uploaded", "uploaded"]);

    // What was there before is there as it was, with no new version.
    let after = photos_in_drive(&s.app);
    for b in &before {
        assert!(after.contains(b), "{} changed or went: {after:?}", b.0);
    }
    assert_eq!(after.len(), 6, "{after:?}");
    let trash = s.app.store.read(|st| st.user("alice").map_or(0, |ns| ns.trash.len()));
    assert_eq!(trash, 0);

    // Retention and garbage collection, with no grace at all.
    let now = hd_common::timefmt::unix_ms();
    s.app.store.apply_retention(now, &hd_store::retention::Policy::default()).unwrap();
    let gc = hd_store::gc::GcOptions { grace_ms: 0, hold_ms: 0, dry_run: false };
    s.app.store.collect_garbage(now, &gc).unwrap();
    assert_eq!(photos_in_drive(&s.app), after);
    for (name, _, data) in &first {
        let r = download(s.addr, &format!("Photos/iPhone/{name}"));
        assert_eq!(r.status, 200, "{name}");
        assert!(r.body == *data, "{name} came back different");
    }
}

#[test]
fn one_request_lists_the_photos_the_drive_lacks() {
    let s = common::start("photos-missing");
    let web = Browser::sign_in(s.addr);
    let phone = web.phone("iPhone");
    let auth = bearer(&phone.token);
    let missing = |list: &str| {
        let h = [("Authorization", auth.as_str()), ("Content-Type", "text/plain")];
        request(s.addr, "POST", "/api/v1/photos/missing", &h, list.as_bytes())
    };
    let list = format!("IMG_0001|{T1}\nIMG_0002|{T1}\nIMG_0001|{T2}");
    assert_eq!(missing(&list).text(), "1\n2\n3");
    assert_eq!(phone.back_up("IMG_0001.HEIC", T1, b"one"), "uploaded");
    let r = missing(&list);
    assert_eq!((r.status, r.text().as_str()), (200, "2\n3"));
    // An unreadable line is sent for upload rather than skipped.
    assert_eq!(missing(&format!("IMG_0001|{T1}\nodd line")).text(), "2");
    assert_eq!(missing(&format!("IMG_0001|{T1}")).text(), "");
    // A stored HEIC never masks a MOV companion, and a second photo with the
    // same name and second is still reported missing until uploaded too.
    assert_eq!(missing(&format!("IMG_0001.MOV|{T1}")).text(), "1");
    assert_eq!(missing(&format!("IMG_0001|{T1}\nIMG_0001|{T1}")).text(), "2");
    assert_eq!(missing("").text(), "");
    let r = missing("IMG_0001|20 Nov 2026 at 09:00");
    assert_eq!(r.status, 400);
    assert!(r.text().contains("ISO 8601"), "{}", r.text());
}
