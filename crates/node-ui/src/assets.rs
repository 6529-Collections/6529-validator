//! The UI's files, compiled into the binary: nothing is loaded from any
//! other server, so the page works with every 6529 service blocked (VX10).

use std::sync::OnceLock;

/// One compiled-in file.
#[derive(Debug)]
pub struct Asset {
    /// Its path under `/assets/` (or `index.html` for the page).
    pub name: &'static str,
    /// `Content-Type`.
    pub content_type: &'static str,
    /// The bytes.
    pub bytes: &'static [u8],
}

macro_rules! assets {
    ($($name:literal => $ct:literal),* $(,)?) => {
        &[$(Asset { name: $name, content_type: $ct, bytes: include_bytes!(concat!("../assets/", $name)) }),*]
    };
}

/// Every file the page uses.
pub static ASSETS: &[Asset] = assets! {
    "index.html" => "text/html; charset=utf-8",
    "app.css" => "text/css; charset=utf-8",
    "boot.js" => "text/javascript; charset=utf-8",
    "icons.js" => "text/javascript; charset=utf-8",
    "language.js" => "text/javascript; charset=utf-8",
    "language-list.js" => "text/javascript; charset=utf-8",
    "language-flags.svg" => "image/svg+xml",
    "languages/en-US.json" => "application/json",
    "languages/en-GB.json" => "application/json",
    "languages/pt-BR.json" => "application/json",
    "languages/es-ES.json" => "application/json",
    "languages/de-DE.json" => "application/json",
    "languages/fr-FR.json" => "application/json",
    "languages/ja-JP.json" => "application/json",
    "languages/ko-KR.json" => "application/json",
    "languages/zh-Hans.json" => "application/json",
    "languages/zh-Hant.json" => "application/json",
    "languages/tr-TR.json" => "application/json",
    "languages/ru-RU.json" => "application/json",
    "languages/af-ZA.json" => "application/json",
    "languages/az-Latn-AZ.json" => "application/json",
    "languages/bn-BD.json" => "application/json",
    "languages/bs-Latn-BA.json" => "application/json",
    "languages/ca-ES.json" => "application/json",
    "languages/cs-CZ.json" => "application/json",
    "languages/da-DK.json" => "application/json",
    "languages/el-GR.json" => "application/json",
    "languages/gl-ES.json" => "application/json",
    "languages/eu-ES.json" => "application/json",
    "languages/lt-LT.json" => "application/json",
    "languages/hi-IN.json" => "application/json",
    "languages/ka-GE.json" => "application/json",
    "languages/kk-Cyrl-KZ.json" => "application/json",
    "languages/lv-LV.json" => "application/json",
    "languages/mk-MK.json" => "application/json",
    "languages/ml-IN.json" => "application/json",
    "languages/mr-IN.json" => "application/json",
    "languages/ms-MY.json" => "application/json",
    "languages/or-IN.json" => "application/json",
    "languages/pa-Guru-IN.json" => "application/json",
    "languages/ro-RO.json" => "application/json",
    "languages/si-LK.json" => "application/json",
    "languages/sk-SK.json" => "application/json",
    "languages/te-IN.json" => "application/json",
    "languages/uz-Latn-UZ.json" => "application/json",
    "languages/bg-BG.json" => "application/json",
    "languages/fi-FI.json" => "application/json",
    "languages/hu-HU.json" => "application/json",
    "languages/hy-AM.json" => "application/json",
    "languages/id-ID.json" => "application/json",
    "languages/it-IT.json" => "application/json",
    "languages/nl-NL.json" => "application/json",
    "languages/pl-PL.json" => "application/json",
    "languages/sr-Cyrl-RS.json" => "application/json",
    "languages/sv-SE.json" => "application/json",
    "languages/sw-KE.json" => "application/json",
    "languages/th-TH.json" => "application/json",
    "languages/uk-UA.json" => "application/json",
    "languages/vi-VN.json" => "application/json",
    "languages/as-IN.json" => "application/json",
    "languages/cy-GB.json" => "application/json",
    "languages/et-EE.json" => "application/json",
    "languages/fil-PH.json" => "application/json",
    "languages/gu-IN.json" => "application/json",
    "languages/hr-HR.json" => "application/json",
    "languages/is-IS.json" => "application/json",
    "languages/jv-ID.json" => "application/json",
    "languages/kn-IN.json" => "application/json",
    "languages/ky-KG.json" => "application/json",
    "languages/lo-LA.json" => "application/json",
    "languages/mn-Cyrl-MN.json" => "application/json",
    "languages/mt-MT.json" => "application/json",
    "languages/my-MM.json" => "application/json",
    "languages/nb-NO.json" => "application/json",
    "languages/ne-NP.json" => "application/json",
    "languages/sl-SI.json" => "application/json",
    "languages/sq-AL.json" => "application/json",
    "languages/ta-IN.json" => "application/json",
    "languages/zu-ZA.json" => "application/json",
    "languages/fa-IR.json" => "application/json",
    "languages/ar.json" => "application/json",
    "languages/he-IL.json" => "application/json",
    "languages/ur-PK.json" => "application/json",
    "lib.js" => "text/javascript; charset=utf-8",
    "chain.js" => "text/javascript; charset=utf-8",
    "awards.js" => "text/javascript; charset=utf-8",
    "account.js" => "text/javascript; charset=utf-8",
    "holdings.js" => "text/javascript; charset=utf-8",
    "transactions.js" => "text/javascript; charset=utf-8",
    // the Transactions page's parts: the families' modules in one list,
    // all your transactions, what waits for you, and provenance notes
    "txfamilies.js" => "text/javascript; charset=utf-8",
    "txhistory.js" => "text/javascript; charset=utf-8",
    "waiting.js" => "text/javascript; charset=utf-8",
    // cancelling transactions this validator sent that still wait
    "txcancel.js" => "text/javascript; charset=utf-8",
    "provenance.js" => "text/javascript; charset=utf-8",
    // a record's details list, Awards' two screens on Transactions, and an
    // identity's apps and devices
    "txdetails.js" => "text/javascript; charset=utf-8",
    "txawards.js" => "text/javascript; charset=utf-8",
    "devices.js" => "text/javascript; charset=utf-8",
    "chainpage.js" => "text/javascript; charset=utf-8",
    "dayline.js" => "text/javascript; charset=utf-8",
    "explorer.js" => "text/javascript; charset=utf-8",
    "records.js" => "text/javascript; charset=utf-8",
    "statements.js" => "text/javascript; charset=utf-8",
    "netawards.js" => "text/javascript; charset=utf-8",
    "send.js" => "text/javascript; charset=utf-8",
    "identity.js" => "text/javascript; charset=utf-8",
    // the identity page: one page for the identity and its wallets, its
    // eight sections in their own files, and their styles
    "idpage.js" => "text/javascript; charset=utf-8",
    "idwho.js" => "text/javascript; charset=utf-8",
    "idneeds.js" => "text/javascript; charset=utf-8",
    "idstanding.js" => "text/javascript; charset=utf-8",
    "idwallets.js" => "text/javascript; charset=utf-8",
    "idvalidators.js" => "text/javascript; charset=utf-8",
    "idcollection.js" => "text/javascript; charset=utf-8",
    "idcontrol.js" => "text/javascript; charset=utf-8",
    "idhistory.js" => "text/javascript; charset=utf-8",
    "idpage.css" => "text/css; charset=utf-8",
    "idwallets.css" => "text/css; charset=utf-8",
    "idvalidators.css" => "text/css; charset=utf-8",
    "idmore.css" => "text/css; charset=utf-8",
    // 6529 AI's providers (P61 1.17): their screens and record, and the
    // checks of their serving keys
    "providers.js" => "text/javascript; charset=utf-8",
    // 6529 AI's model list (its part A): its screens and record
    "models.js" => "text/javascript; charset=utf-8",
    "aikeys.js" => "text/javascript; charset=utf-8",
    // one change at a time in a nonce's namespace, for every screen that signs
    "pending.js" => "text/javascript; charset=utf-8",
    "assets.js" => "text/javascript; charset=utf-8",
    "nft.js" => "text/javascript; charset=utf-8",
    // rule version 9: signing requests and signing rules
    "cosign.js" => "text/javascript; charset=utf-8",
    "rules.js" => "text/javascript; charset=utf-8",
    // whether a shared wallet's rules fit one transaction
    "fit.js" => "text/javascript; charset=utf-8",
    // rule version 10: proposals
    "proposals.js" => "text/javascript; charset=utf-8",
    // rule version 15: a member's own approval of a proposal
    "memberapprove.js" => "text/javascript; charset=utf-8",
    // rule version 15: new rules for a shared wallet, by proposal
    "ruleproposal.js" => "text/javascript; charset=utf-8",
    // rule version 15: proposing a stop or a recovery, sending a rule
    // change, closing one's own proposal
    "proposalactions.js" => "text/javascript; charset=utf-8",
    "escrow.js" => "text/javascript; charset=utf-8",
    "held.js" => "text/javascript; charset=utf-8",
    "sponsor.js" => "text/javascript; charset=utf-8",
    "sponsorfee.js" => "text/javascript; charset=utf-8",
    // rule version 18: pay several people at once
    "batch.js" => "text/javascript; charset=utf-8",
    "ids.js" => "text/javascript; charset=utf-8",
    // a transaction's progress in the words every screen uses
    "txstate.js" => "text/javascript; charset=utf-8",
    "chainauth.js" => "text/javascript; charset=utf-8",
    "nav.js" => "text/javascript; charset=utf-8",
    "market.js" => "text/javascript; charset=utf-8",
    "picture.js" => "text/javascript; charset=utf-8",
    "shield.js" => "text/javascript; charset=utf-8",
    "ring.js" => "text/javascript; charset=utf-8",
    "torspeed.js" => "text/javascript; charset=utf-8",
    "views.js" => "text/javascript; charset=utf-8",
    "pages.js" => "text/javascript; charset=utf-8",
    "notes.js" => "text/javascript; charset=utf-8",
    "health.js" => "text/javascript; charset=utf-8",
    "network.js" => "text/javascript; charset=utf-8",
    "peers.js" => "text/javascript; charset=utf-8",
    "setup.js" => "text/javascript; charset=utf-8",
    "explain.js" => "text/javascript; charset=utf-8",
    "countries.js" => "text/javascript; charset=utf-8",
    "grant.js" => "text/javascript; charset=utf-8",
    // the identity extras' screens, words and checks
    "idextras.js" => "text/javascript; charset=utf-8",
    // proxy TDH (the pTDH row): its screens, words and checks
    "ptdh.js" => "text/javascript; charset=utf-8",
    // The 6529 wallet (DESIGN.md Part C): passkeys, the recovery code,
    // the wallet's rules, words, routes and screens.
    "p256.js" => "text/javascript; charset=utf-8",
    "passkey.js" => "text/javascript; charset=utf-8",
    "wallet-rules.js" => "text/javascript; charset=utf-8",
    "wallet-words.js" => "text/javascript; charset=utf-8",
    "wallet-api.js" => "text/javascript; charset=utf-8",
    "wallet.js" => "text/javascript; charset=utf-8",
    // the waves' results ready to settle (rule version 7)
    "settle.js" => "text/javascript; charset=utf-8",
    // a wave's curations (P61 "Curation")
    "curation.js" => "text/javascript; charset=utf-8",
    "family.js" => "text/javascript; charset=utf-8",
    // the pages that act as this computer's identity on the chain, for
    // the identity switch's note
    "chainpaths.js" => "text/javascript; charset=utf-8",
    "app.js" => "text/javascript; charset=utf-8",
    "glyph-6529.svg" => "image/svg+xml",
    "app-icon.svg" => "image/svg+xml",
    "tray.svg" => "image/svg+xml",
    "tray-light.svg" => "image/svg+xml",
    "fonts/Montserrat-Variable.woff2" => "font/woff2",
    "fonts/SourceCodePro-Regular.woff2" => "font/woff2",
    // tools/tdhpage/build.py generates the guide at /help/tdh.
    "tdh.html" => "text/html; charset=utf-8",
    "tdh.css" => "text/css; charset=utf-8",
    "tdh.js" => "text/javascript; charset=utf-8",
};

/// The file named `name`.
pub fn get(name: &str) -> Option<&'static Asset> {
    ASSETS.iter().find(|a| a.name == name)
}

/// A strong validator for a file: FNV-1a over its bytes, computed once.
pub fn etag(a: &Asset) -> &'static str {
    static TAGS: OnceLock<Vec<String>> = OnceLock::new();
    let tags = TAGS.get_or_init(|| ASSETS.iter().map(|a| format!("\"{:016x}\"", fnv1a(a.bytes))).collect());
    let i = ASSETS.iter().position(|x| std::ptr::eq(x, a)).unwrap_or(0);
    &tags[i]
}

fn fnv1a(b: &[u8]) -> u64 {
    fnv1a_from(0xcbf2_9ce4_8422_2325, b)
}

fn fnv1a_from(start: u64, b: &[u8]) -> u64 {
    b.iter().fold(start, |h, x| (h ^ u64::from(*x)).wrapping_mul(0x0100_0000_01b3))
}

/// The build the page's files are from: the release, then FNV-1a over
/// every file's name and bytes (`0.1.0-rc.20+5b0c…`), so two builds of one
/// release with other files differ too. The page carries it in its
/// `<html data-build>` and the session says it again: a tab left open
/// across an update sees the two differ and reloads (rc.20).
pub fn page_build() -> &'static str {
    static BUILD: OnceLock<String> = OnceLock::new();
    BUILD.get_or_init(|| {
        let h = ASSETS.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, a| {
            let h = fnv1a_from(h, a.name.as_bytes());
            let h = fnv1a_from(h, &[0]);
            let h = fnv1a_from(h, &(a.bytes.len() as u64).to_le_bytes());
            fnv1a_from(h, a.bytes)
        });
        format!("{}+{h:016x}", node_api::RELEASE)
    })
}

/// index.html as served: its `<html>` stamped with [`page_build`].
pub fn page() -> &'static [u8] {
    static PAGE: OnceLock<Vec<u8>> = OnceLock::new();
    PAGE.get_or_init(|| {
        let raw = std::str::from_utf8(get("index.html").expect("index.html is compiled in").bytes)
            .expect("index.html is UTF-8");
        assert!(raw.contains("<html "), "index.html has an <html> tag to stamp");
        raw.replacen("<html ", &format!("<html data-build=\"{}\" ", page_build()), 1).into_bytes()
    })
}

/// The served page's tag: over the stamped bytes, so it changes with the
/// build even when index.html itself doesn't.
pub fn page_etag() -> &'static str {
    static TAG: OnceLock<String> = OnceLock::new();
    TAG.get_or_init(|| format!("\"{:016x}\"", fnv1a(page())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exception is that one link: a second link to DB-IP, the link in
    /// another place or another file, another href, or any other address
    /// still fails.
    #[test]
    fn the_one_allowed_link_is_exactly_the_db_ip_credit() {
        let text = std::str::from_utf8(get("setup.js").unwrap().bytes).unwrap();
        assert_eq!(remote_in("setup.js", text.as_bytes()), None, "the page as built");
        let fails = |name: &str, t: String| remote_in(name, t.as_bytes()).is_some();
        let twice = text.replacen(
            "export function ipCredit(",
            &format!("const x = {DBIP_CREDIT};\nexport function ipCredit("),
            1,
        );
        assert!(fails("setup.js", twice), "a second copy");
        let outside = text.replacen(DBIP_CREDIT, "null", 1) + &format!("const y = {DBIP_CREDIT};\n");
        assert!(fails("setup.js", outside), "the link outside ipCredit");
        assert!(fails("setup.js", format!("{text}const z = \"https://example.com\";\n")), "any other address");
        assert!(fails("pages.js", format!("const w = {DBIP_CREDIT};\n")), "the link in another file");
        assert!(fails("setup.js", text.replace("https://db-ip.com", "https://db-ip.com/x")), "another href");
        assert!(fails("setup.js", text.replace("noopener noreferrer", "noopener")), "another rel");
        // The feedback link the same way: once, in reportProblem, as written.
        let views = std::str::from_utf8(get("views.js").unwrap().bytes).unwrap();
        assert_eq!(remote_in("views.js", views.as_bytes()), None, "views.js as built");
        assert!(fails("views.js", format!("{views}const v = {FEEDBACK};\n")), "a second feedback link");
        assert!(fails("views.js", views.replace("#send-feedback", "#feedback")), "another address");
        assert!(fails("pages.js", format!("const w = {FEEDBACK};\n")), "the link in another file");
        // The signing page's address the same way: once, in grant.js, as
        // written; never a second address there.
        let grant = std::str::from_utf8(get("grant.js").unwrap().bytes).unwrap();
        assert_eq!(remote_in("grant.js", grant.as_bytes()), None, "grant.js as built");
        assert!(fails("grant.js", format!("{grant}{SIGN_AT}\n")), "a second copy");
        assert!(
            fails("grant.js", grant.replace("6529.io/validator/authorize", "6529.io/validator/authorise")),
            "another address"
        );
        assert!(fails("grant.js", format!("{grant}const z = \"https://example.com\";\n")), "any other address");
        assert!(fails("lib.js", format!("{SIGN_AT}\n")), "the address in another file");
    }

    #[test]
    fn every_asset_is_present_and_named_once() {
        for a in ASSETS {
            assert!(!a.bytes.is_empty(), "{}", a.name);
            assert_eq!(ASSETS.iter().filter(|b| b.name == a.name).count(), 1, "{}", a.name);
            assert!(etag(a).starts_with('"'));
        }
        assert!(get("index.html").is_some());
        assert!(get("nope.js").is_none());
        assert_ne!(etag(get("app.js").unwrap()), etag(get("app.css").unwrap()));
    }

    /// The page's one link off this machine: DB-IP's credit, which its
    /// licence asks for (CC BY 4.0, a link back to DB-IP.com). A link sends
    /// nothing until it is clicked. It is allowed exactly once, in
    /// setup.js's `ipCredit`, written as here, and nowhere else.
    const DBIP_CREDIT: &str =
        r#"h("a", { href: "https://db-ip.com", rel: "noopener noreferrer", target: "_blank" }, "DB-IP.com")"#;

    /// The second (rc.7): the download page's "Send feedback" section,
    /// where a holder reports a problem. Allowed exactly once, in views.js's
    /// `reportProblem`, written as here.
    const FEEDBACK: &str = r#"h("a", { href: "https://6529.io/validator#send-feedback", rel: "noopener noreferrer", target: "_blank" }, "Send feedback")"#;

    /// The third (rc.10): the address of 6529.io's signing page, which the
    /// Authorize step draws as a code and copies, with the draft after `#`
    /// ("Sign on your phone", grant.js `draftLink`). The page never fetches
    /// or opens it. Allowed exactly once, in grant.js, written as here.
    const SIGN_AT: &str = r#"export const SIGN_AT = "https://6529.io/validator/authorize";"#;

    /// The fourth (rule version 9): the two WebAuthn origin forms the chain
    /// rebuilds from a passkey's rpId (DESIGN.md B3 check 3), which
    /// passkey.js compares with what the browser signed. Names, never
    /// fetched. Allowed exactly once, in passkey.js, written as here.
    const ORIGIN_FORMS: &str = r#"export const ORIGIN_FORMS = ["http://localhost", "https://"];"#;

    /// Why the text of the asset `name` refers to something off this
    /// machine, after the one allowed link is taken out; `None` when it
    /// refers to nothing.
    fn remote_in(name: &str, bytes: &[u8]) -> Option<String> {
        // The SVG namespace is a name, never fetched.
        let mut text = std::str::from_utf8(bytes).unwrap().replace("http://www.w3.org/", "");
        if name == "views.js" {
            let n = text.matches(FEEDBACK).count();
            if n != 1 {
                return Some(format!("views.js holds the feedback link {n} times, not once"));
            }
            let inside = text.find("export function reportProblem(").and_then(|at| {
                let end = at + text[at..].find("\n}\n")?;
                Some(text[at..end].contains(FEEDBACK))
            });
            if inside != Some(true) {
                return Some("the feedback link is outside reportProblem".into());
            }
            text = text.replacen(FEEDBACK, "", 1);
        }
        if name == "grant.js" {
            let n = text.matches(SIGN_AT).count();
            if n != 1 {
                return Some(format!("grant.js holds the signing page's address {n} times, not once"));
            }
            text = text.replacen(SIGN_AT, "", 1);
        }
        if name == "passkey.js" {
            let n = text.matches(ORIGIN_FORMS).count();
            if n != 1 {
                return Some(format!("passkey.js holds the origin forms {n} times, not once"));
            }
            text = text.replacen(ORIGIN_FORMS, "", 1);
        }
        if name == "setup.js" {
            let n = text.matches(DBIP_CREDIT).count();
            if n != 1 {
                return Some(format!("setup.js holds the DB-IP credit {n} times, not once"));
            }
            let in_credit = text.find("export function ipCredit(").and_then(|at| {
                let end = at + text[at..].find("\n}\n")?;
                Some(text[at..end].contains(DBIP_CREDIT))
            });
            if in_credit != Some(true) {
                return Some("the DB-IP link is outside ipCredit".into());
            }
            text = text.replacen(DBIP_CREDIT, "", 1);
        }
        ["http://", "https://", "//cdn", "fonts.googleapis", "@import"]
            .into_iter()
            .find(|r| text.contains(r))
            .map(|r| format!("{name} mentions {r}"))
    }

    #[test]
    fn the_page_loads_nothing_remote_and_runs_no_inline_script() {
        for a in ASSETS.iter().filter(|a| a.content_type.starts_with("text/")) {
            assert_eq!(remote_in(a.name, a.bytes), None);
        }
        let html = std::str::from_utf8(get("index.html").unwrap().bytes).unwrap();
        // Every <script> has a src; no inline handlers; no style attributes
        // (the CSP refuses them, so they would silently do nothing).
        for (i, _) in html.match_indices("<script") {
            let tag = &html[i..i + html[i..].find('>').unwrap()];
            assert!(tag.contains("src=\"/assets/"), "inline script: {tag}");
        }
        for bad in [" onclick=", " onload=", " style=\"", "<style", "javascript:"] {
            assert!(!html.contains(bad), "index.html contains {bad}");
        }
        for a in ASSETS.iter().filter(|a| a.name.ends_with(".js")) {
            let (js, t) = (a.name, std::str::from_utf8(a.bytes).unwrap());
            for bad in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "new Function",
                "DOMParser",
                "createContextualFragment",
                ".style.",
                "cssText",
            ] {
                assert!(!t.contains(bad), "{js} uses {bad}");
            }
            assert!(!t.contains("setAttribute(\"style\""), "{js} sets a style attribute");
        }
        // The SVG files carry no <style> (the CSP refuses inline styles).
        for a in ASSETS.iter().filter(|a| a.name.ends_with(".svg")) {
            let t = std::str::from_utf8(a.bytes).unwrap();
            assert!(!t.contains("<style") && !t.contains("style="), "{} has a style", a.name);
        }
    }

    /// Every module a script imports is compiled in (a missing one is a blank
    /// page): Settings › Peers (peers.js) among them.
    #[test]
    fn every_import_is_a_compiled_in_asset() {
        for a in ASSETS.iter().filter(|a| a.name.ends_with(".js")) {
            let t = std::str::from_utf8(a.bytes).unwrap();
            for (i, _) in t.match_indices("from \"./") {
                let at = i + "from \"./".len();
                let name = &t[at..at + t[at..].find('"').unwrap()];
                assert!(get(name).is_some(), "{} imports {name}, which is not compiled in", a.name);
            }
        }
        let pages = std::str::from_utf8(get("pages.js").unwrap().bytes).unwrap();
        assert!(pages.contains("import { peersCard } from \"./peers.js\""));
        let peers = std::str::from_utf8(get("peers.js").unwrap().bytes).unwrap();
        for want in ["/api/v1/peers", "Add a peer", "\"Add peer\""] {
            assert!(peers.contains(want), "peers.js lacks {want}");
        }
        // The page's check before sending says what the validator says.
        use crate::peers::words;
        for w in [
            words::EMPTY,
            words::NOT_AN_ADDRESS,
            words::NO_PEER_ID,
            words::BAD_NAME,
            words::NO_TRANSPORT,
            words::BUILT_IN,
            words::ADDED,
            words::ONE_PEER,
        ] {
            assert!(peers.contains(&format!("\"{w}\"")), "peers.js lacks the words {w:?}");
        }
        // The home Bootstrap setting, in the validator's words.
        for w in [
            words::BOOTSTRAP_TITLE,
            words::BOOTSTRAP_WHAT,
            words::BOOTSTRAP_PRIVACY,
            words::BOOTSTRAP_UPTIME,
            words::BOOTSTRAP_LINK,
            words::BOOTSTRAP_APART,
            words::BOOTSTRAP_OFF_ADDRESS,
        ] {
            assert!(peers.contains(&format!("\"{w}\"")), "peers.js lacks the words {w:?}");
        }
    }

    /// UI-SPEC §2.4: the day's name is frozen, and picture.js holds the same
    /// word lists as node_api::hex (the CLI's copy), in the same order.
    #[test]
    fn the_page_names_days_as_the_cli_does() {
        let js = std::str::from_utf8(get("picture.js").unwrap().bytes).unwrap();
        let list = |name: &str| -> Vec<String> {
            let start = js.find(&format!("export const {name} = [")).unwrap();
            let end = start + js[start..].find("];").unwrap();
            js[start..end].split('"').skip(1).step_by(2).map(str::to_string).collect()
        };
        assert_eq!(list("ADJ"), node_api::hex::NAME_ADJECTIVES.to_vec());
        assert_eq!(list("NOUN"), node_api::hex::NAME_NOUNS.to_vec());
    }

    fn text(name: &str) -> &'static str {
        std::str::from_utf8(get(name).unwrap().bytes).unwrap()
    }

    /// P53 §15.4 (conformance C15.9, item 14): the first screen, for a new
    /// validator (Welcome) and a running one (Today, and every screen with
    /// the standard footer), says 6529 never starts a DM with you or asks for
    /// a seed phrase, and links the plain-words page; the login screen
    /// carries the line too.
    #[test]
    fn every_first_screen_has_the_anti_scam_line_and_the_plain_words_link() {
        let app = text("app.js");
        // B16: the guide's form, as the installers and the CLI say it.
        assert!(app.contains("const ANTI_SCAM = \"6529 never starts a DM with you or asks for a seed phrase\";"));
        let footer = &app[app.find("function footer(f)").unwrap()..app.find("function torBanner()").unwrap()];
        assert_eq!(footer.matches("ANTI_SCAM").count(), 3, "the minimal, setup and standard footers");
        assert_eq!(footer.matches("plainWords()").count(), 2, "the setup and standard footers link the page");
        assert!(app.contains("href: \"/help\", \"data-nav\": \"\" }, tr(\"Help\")"));
        assert!(app.contains("foot: { minimal: true } };"), "the login screen");
        let setup = text("setup.js");
        let welcome = &setup[setup.find("export function welcome").unwrap()
            ..setup.find("// ---------------------------------------------------------------- Make your key").unwrap()];
        // "How it works" opens the plain-words page (judge round 1: "Read it
        // in plain words" implied the page itself isn't).
        assert!(
            welcome.contains("{ href: \"/help\", \"data-nav\": \"\" }, tr(\"How it works\")")
                && welcome.contains("foot: { setup: true, welcome: true }")
        );
        assert!(
            text("explain.js").contains("[\"what\", \"What does my validator do?\""),
            "the plain-words page itself (Help, explain.js)"
        );
    }

    /// P53 §15.2 step 3 (item 16): Tor off on a home machine is a warning on
    /// every screen and is asked about before Settings turns it off; a
    /// data-center machine gets the plain fact.
    #[test]
    fn tor_off_at_home_is_a_clear_warning() {
        let app = text("app.js");
        let banner = &app[app.find("function torBanner()").unwrap()..];
        assert!(banner.contains("st.mode === \"rack\" || st.tor.enabled) return null"));
        assert!(banner.contains("role: \"alert\"") && banner.contains("internet address"));
        assert!(app.contains("parts.push(torBanner());"));
        let views = text("views.js");
        assert!(views.contains("export function torOff(st)"));
        let pages = text("pages.js");
        assert!(pages.contains("if (!v && home) { S.torConfirm = true; S.torFocus = true; A.rerender(); return; }"));
        assert!(pages.contains("Turn Tor off on this home machine?"));
    }

    /// The security review's Low "Grant page": the page checks the node's
    /// typed data itself (domain, primaryType, purpose) before a wallet
    /// sees it, with the protocol's own constants, and it calls no wallet
    /// method but eth_requestAccounts and eth_signTypedData_v4.
    #[test]
    fn the_grant_page_checks_the_typed_data_with_the_protocol_s_constants() {
        let js = std::str::from_utf8(get("grant.js").unwrap().bytes).unwrap();
        for want in [
            format!("PURPOSE = {:?}", keys::provisional::GRANT_PURPOSE),
            format!("DOMAIN_NAME = {:?}", keys::provisional::GRANT_DOMAIN_NAME),
            format!("DOMAIN_VERSION = {:?}", keys::provisional::GRANT_DOMAIN_VERSION),
            format!("MAINNET_SALT = {:?}", node_api::hex::h32(&node_api::NetworkParams::mainnet().registry_domain)),
        ] {
            assert!(js.contains(&want), "grant.js lacks {want}");
        }
        for check in [
            "typed.primaryType !== \"ValidatorGrant\"",
            "m.purpose !== PURPOSE",
            "d.name !== DOMAIN_NAME",
            "checkTypedData(typed",
        ] {
            assert!(js.contains(check), "grant.js lacks {check}");
        }
        for a in ASSETS.iter().filter(|a| a.name.ends_with(".js")) {
            let t = std::str::from_utf8(a.bytes).unwrap();
            let call = "request({ method: \"";
            for (i, _) in t.match_indices(call) {
                let at = i + call.len();
                let m = &t[at..at + t[at..].find('"').unwrap()];
                assert!(["eth_requestAccounts", "eth_signTypedData_v4"].contains(&m), "{} calls {m}", a.name);
            }
        }
    }
}
