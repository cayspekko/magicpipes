//! The VNC desktop page's client, for whoever serves the page: the server (`/desktop/<name>` on
//! the management host) and the agent (`add <port> --vnc --web`). noVNC's library is vendored
//! unchanged in `assets/vnc/novnc/` (the README beside it has the version and digest); `page.mjs`
//! is ours, and the markup here is what it drives.

/// The page's script. It imports `./novnc/core/rfb.js`, so noVNC's files go under `novnc/` beside
/// it. It opens the WebSocket the page's `<body data-ws>` names, and calls the desktop by its
/// `data-name`.
pub const PAGE_JS: &str = include_str!("../assets/vnc/page.mjs");

/// The page's toolbar: Connect, then whatever the VNC server asks for (nothing, a password, or a
/// user name and password), then the keys a browser keeps for itself.
pub const TOOLBAR: &str = r#"<form class="login" id="go"><button class="btn primary">Connect</button></form>
<form class="login" id="login" hidden><span class="field" id="f-user" hidden><label for="vu">User</label><input id="vu" type="text" name="user" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="256"></span>
<span class="field"><label for="vp">Password</label><input id="vp" class="pw" type="password" name="password" autocomplete="current-password" maxlength="512" required></span><button class="btn primary">Sign in</button></form>
<div class="keys" id="keys" hidden><button class="btn" id="cad" type="button">Ctrl+Alt+Del</button><button class="btn" id="bye" type="button">Disconnect</button></div>
<span class="hint">The VNC server checks its own password; MagicPipes doesn't keep it</span>"#;

/// Where noVNC draws.
pub const SCREEN: &str = r#"<div class="vnc" id="vnc"></div>"#;

/// What a desktop page adds to the terminal page's layout (`terminal::style`): a screen without a
/// margin, and the toolbar's fields and keys.
pub const STYLE: &str = r#"
.screen.desk{padding:0;background:#000;display:flex}
.screen.desk .vnc{flex:1;min-width:0;min-height:0;display:flex}
.login .field{display:flex;align-items:center;gap:8px;min-width:0}.login .field[hidden]{display:none}
.login input.pw{font-family:inherit}
.keys{display:flex;gap:8px;flex-wrap:wrap}.keys[hidden],.login[hidden]{display:none}
.keys .btn{padding:6px 12px;font-size:13px}
"#;

/// The page's policy. noVNC is plain script: it draws JPEG rectangles and its cursor from `data:`
/// images.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; \
                       connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The greeting a VNC server opens with: `RFB 003.008\n`. Whoever carries the page's bytes reads
/// it first, so the page can say when the machine isn't one.
pub const RFB_GREETING: usize = 12;

/// Whether `greeting` is how a VNC server starts.
pub fn greets(greeting: &[u8]) -> bool {
    greeting.len() == RFB_GREETING && greeting.starts_with(b"RFB ")
}

/// Every file of noVNC the page can import, by its path under `novnc/`.
/// What names this build's version of the page's files: a digest of them all, which goes in their
/// path (`/assets/vnc/<version>/…`), so a browser never runs one build's page with another's
/// script, and the files can be cached for good. The files name each other by relative path, so
/// they come from the same version.
pub fn version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let all: String = std::iter::once(PAGE_JS).chain(FILES.iter().map(|(_, body)| *body)).collect();
        crate::secret::sha256_hex(&all)[..16].to_string()
    });
    &VERSION
}

pub const FILES: &[(&str, &str)] = &[
    ("core/base64.js", include_str!("../assets/vnc/novnc/core/base64.js")),
    ("core/crypto/aes.js", include_str!("../assets/vnc/novnc/core/crypto/aes.js")),
    ("core/crypto/bigint.js", include_str!("../assets/vnc/novnc/core/crypto/bigint.js")),
    ("core/crypto/crypto.js", include_str!("../assets/vnc/novnc/core/crypto/crypto.js")),
    ("core/crypto/des.js", include_str!("../assets/vnc/novnc/core/crypto/des.js")),
    ("core/crypto/dh.js", include_str!("../assets/vnc/novnc/core/crypto/dh.js")),
    ("core/crypto/md5.js", include_str!("../assets/vnc/novnc/core/crypto/md5.js")),
    ("core/crypto/rsa.js", include_str!("../assets/vnc/novnc/core/crypto/rsa.js")),
    ("core/decoders/copyrect.js", include_str!("../assets/vnc/novnc/core/decoders/copyrect.js")),
    ("core/decoders/h264.js", include_str!("../assets/vnc/novnc/core/decoders/h264.js")),
    ("core/decoders/hextile.js", include_str!("../assets/vnc/novnc/core/decoders/hextile.js")),
    ("core/decoders/jpeg.js", include_str!("../assets/vnc/novnc/core/decoders/jpeg.js")),
    ("core/decoders/raw.js", include_str!("../assets/vnc/novnc/core/decoders/raw.js")),
    ("core/decoders/rre.js", include_str!("../assets/vnc/novnc/core/decoders/rre.js")),
    ("core/decoders/tight.js", include_str!("../assets/vnc/novnc/core/decoders/tight.js")),
    ("core/decoders/tightpng.js", include_str!("../assets/vnc/novnc/core/decoders/tightpng.js")),
    ("core/decoders/zlib.js", include_str!("../assets/vnc/novnc/core/decoders/zlib.js")),
    ("core/decoders/zrle.js", include_str!("../assets/vnc/novnc/core/decoders/zrle.js")),
    ("core/deflator.js", include_str!("../assets/vnc/novnc/core/deflator.js")),
    ("core/display.js", include_str!("../assets/vnc/novnc/core/display.js")),
    ("core/encodings.js", include_str!("../assets/vnc/novnc/core/encodings.js")),
    ("core/inflator.js", include_str!("../assets/vnc/novnc/core/inflator.js")),
    ("core/input/domkeytable.js", include_str!("../assets/vnc/novnc/core/input/domkeytable.js")),
    ("core/input/fixedkeys.js", include_str!("../assets/vnc/novnc/core/input/fixedkeys.js")),
    ("core/input/gesturehandler.js", include_str!("../assets/vnc/novnc/core/input/gesturehandler.js")),
    ("core/input/keyboard.js", include_str!("../assets/vnc/novnc/core/input/keyboard.js")),
    ("core/input/keysym.js", include_str!("../assets/vnc/novnc/core/input/keysym.js")),
    ("core/input/keysymdef.js", include_str!("../assets/vnc/novnc/core/input/keysymdef.js")),
    ("core/input/util.js", include_str!("../assets/vnc/novnc/core/input/util.js")),
    ("core/input/vkeys.js", include_str!("../assets/vnc/novnc/core/input/vkeys.js")),
    ("core/input/xtscancodes.js", include_str!("../assets/vnc/novnc/core/input/xtscancodes.js")),
    ("core/ra2.js", include_str!("../assets/vnc/novnc/core/ra2.js")),
    ("core/rfb.js", include_str!("../assets/vnc/novnc/core/rfb.js")),
    ("core/util/browser.js", include_str!("../assets/vnc/novnc/core/util/browser.js")),
    ("core/util/cursor.js", include_str!("../assets/vnc/novnc/core/util/cursor.js")),
    ("core/util/element.js", include_str!("../assets/vnc/novnc/core/util/element.js")),
    ("core/util/events.js", include_str!("../assets/vnc/novnc/core/util/events.js")),
    ("core/util/eventtarget.js", include_str!("../assets/vnc/novnc/core/util/eventtarget.js")),
    ("core/util/int.js", include_str!("../assets/vnc/novnc/core/util/int.js")),
    ("core/util/logging.js", include_str!("../assets/vnc/novnc/core/util/logging.js")),
    ("core/util/strings.js", include_str!("../assets/vnc/novnc/core/util/strings.js")),
    ("core/websock.js", include_str!("../assets/vnc/novnc/core/websock.js")),
    ("vendor/pako/lib/utils/common.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/utils/common.js")),
    ("vendor/pako/lib/zlib/adler32.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/adler32.js")),
    ("vendor/pako/lib/zlib/constants.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/constants.js")),
    ("vendor/pako/lib/zlib/crc32.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/crc32.js")),
    ("vendor/pako/lib/zlib/deflate.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/deflate.js")),
    ("vendor/pako/lib/zlib/gzheader.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/gzheader.js")),
    ("vendor/pako/lib/zlib/inffast.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/inffast.js")),
    ("vendor/pako/lib/zlib/inflate.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/inflate.js")),
    ("vendor/pako/lib/zlib/inftrees.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/inftrees.js")),
    ("vendor/pako/lib/zlib/messages.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/messages.js")),
    ("vendor/pako/lib/zlib/trees.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/trees.js")),
    ("vendor/pako/lib/zlib/zstream.js", include_str!("../assets/vnc/novnc/vendor/pako/lib/zlib/zstream.js")),
];

#[cfg(test)]
mod tests {
    /// A file added to the folder (a new noVNC version) and not listed here would be a 404 to the
    /// page, so the list must be the folder's scripts, exactly.
    #[test]
    fn every_script_in_the_folder_is_served() {
        fn walk(dir: &std::path::Path, base: &std::path::Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, base, found);
                } else if path.extension().is_some_and(|e| e == "js") {
                    found.push(path.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/"));
                }
            }
        }
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/vnc/novnc");
        let mut found = Vec::new();
        walk(&base, &base, &mut found);
        found.sort();
        let mut listed: Vec<String> = super::FILES.iter().map(|(p, _)| p.to_string()).collect();
        listed.sort();
        assert_eq!(found, listed);
    }

    /// The page's script finds what it drives by these ids.
    #[test]
    fn the_markup_has_what_the_script_drives() {
        for id in ["go", "login", "f-user", "keys", "cad", "bye"] {
            let driven = super::PAGE_JS.contains(&format!(r#"$("{id}")"#)) || super::PAGE_JS.contains(&format!("const {id} = "));
            assert!(super::TOOLBAR.contains(&format!(r#"id="{id}""#)) && driven, "{id}");
        }
        assert!(super::SCREEN.contains(r#"id="vnc""#) && super::PAGE_JS.contains(r#"$("vnc")"#));
        assert!(super::PAGE_JS.contains(r#"from "./novnc/core/rfb.js""#) && super::FILES.iter().any(|(path, _)| *path == "core/rfb.js"));
    }

    #[test]
    fn a_vnc_server_greets_with_its_version() {
        assert!(super::greets(b"RFB 003.008\n") && super::greets(b"RFB 003.889\n"));
        assert!(!super::greets(b"SSH-2.0-Open") && !super::greets(b"RFB 003.008") && !super::greets(b""));
    }

    /// D4 of docs/test-plans/agent-served-vnc.md: the noVNC files compiled in are the `.js` files of
    /// `assets/vnc/novnc/` exactly: the same paths, none twice, and under each path that file's own
    /// bytes (the test above compares the names; a path listed with another file's text would pass
    /// it and give the page the wrong module).
    #[test]
    fn d4_the_files_compiled_in_are_the_folders_scripts_and_their_text() {
        fn walk(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else if path.extension().is_some_and(|e| e == "js") {
                    found.push(path);
                }
            }
        }
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/vnc/novnc");
        let mut on_disk = Vec::new();
        walk(&base, &mut on_disk);
        let on_disk: std::collections::BTreeMap<String, String> =
            on_disk.iter().map(|path| (path.strip_prefix(&base).unwrap().to_string_lossy().replace('\\', "/"), std::fs::read_to_string(path).unwrap())).collect();
        let compiled: std::collections::BTreeMap<&str, &str> = super::FILES.iter().copied().collect();
        assert_eq!(compiled.len(), super::FILES.len(), "a path is listed twice");
        assert_eq!(compiled.keys().copied().collect::<Vec<_>>(), on_disk.keys().map(String::as_str).collect::<Vec<_>>());
        for (path, text) in &compiled {
            assert!(!text.is_empty() && *text == on_disk[*path], "{path} is compiled in with other text than the file's");
        }
        // Nothing but scripts is among them, and the one the page imports is.
        assert!(compiled.keys().all(|path| path.ends_with(".js") && !path.starts_with('/') && !path.contains("..")), "{:?}", compiled.keys());
        assert!(compiled.contains_key("core/rfb.js"));
    }
}
