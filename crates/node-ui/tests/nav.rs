//! The page's tabs and the ≡ list's actions are one list (owner, 9 Nov
//! 2026): `assets/nav.js` says exactly what `node_ui::nav` says, entry for
//! entry and in the same order, and the page's script takes its tabs from
//! there only.

use node_ui::nav::{Does, ACTIONS, QUIT, QUIT_TITLE, TABS};

const NAV_JS: &str = include_str!("../assets/nav.js");
const APP_JS: &str = include_str!("../assets/app.js");

/// The script's lists as the Rust lists write them.
fn expected() -> String {
    let mut js = String::from("export const TABS = [\n");
    for t in TABS {
        js.push_str(&format!("  {{ route: \"{}\", key: \"{}\", label: \"{}\" }},\n", t.route, t.key, t.label));
    }
    js.push_str("];\n");
    js
}

fn item(i: &node_ui::nav::Item) -> String {
    match i.does {
        Does::Page(p) => format!("{{ key: \"{}\", label: \"{}\", page: \"{p}\" }}", i.key, i.label),
        Does::App(w) => format!("{{ key: \"{}\", label: \"{}\", app: \"{w}\" }}", i.key, i.label),
    }
}

#[test]
fn the_scripts_tabs_are_the_rust_tabs() {
    assert!(NAV_JS.contains(&expected()), "assets/nav.js TABS differs from node_ui::nav::TABS:\n{}", expected());
    assert_eq!(NAV_JS.matches("export const TABS").count(), 1);
}

#[test]
fn the_scripts_actions_are_the_rust_actions() {
    let mut js = String::from("export const ACTIONS = [\n");
    for a in &ACTIONS {
        js.push_str(&format!("  {},\n", item(a)));
    }
    js.push_str("];\n");
    assert!(NAV_JS.contains(&js), "assets/nav.js ACTIONS differs from node_ui::nav::ACTIONS:\n{js}");
    assert!(NAV_JS.contains(&format!("export const QUIT = {};\n", item(&QUIT))));
    assert!(NAV_JS.contains(&format!("export const QUIT_TITLE = \"{QUIT_TITLE}\";\n")));
}

/// No second list: the top bar, the phone's tab bar, ≡'s list and the
/// footer read nav.js, and no other file of the page writes a tab or an
/// action of its own.
#[test]
fn the_page_has_no_second_list() {
    let lib = std::str::from_utf8(node_ui::assets::get("lib.js").unwrap().bytes).unwrap();
    assert!(APP_JS.contains("import { TABS, ACTIONS } from \"./nav.js\";"));
    assert!(lib.contains("import { ACTIONS, QUIT, QUIT_TITLE } from \"./nav.js\";"));
    for a in node_ui::assets::ASSETS.iter().filter(|a| a.name.ends_with(".js") && a.name != "nav.js") {
        let js = std::str::from_utf8(a.bytes).unwrap();
        for t in TABS {
            assert!(
                !js.contains(&format!("\"{}\", \"{}\"", t.key, t.label)),
                "{} writes the tab {:?}",
                a.name,
                t.label
            );
        }
    }
    for js in [APP_JS, lib] {
        for a in ACTIONS.iter().chain([&QUIT]).filter(|a| a.key != "help") {
            assert!(!js.contains(&format!("\"{}\"", a.label)), "the label {:?} is written outside nav.js", a.label);
        }
    }
    assert!(node_ui::assets::get("nav.js").is_some(), "served to the page");
}

#[test]
fn the_app_opens_only_the_lists_pages() {
    for t in TABS {
        assert!(node_ui::nav::is_route(t.route), "{}", t.route);
    }
    assert!(node_ui::nav::is_route("/help") && node_ui::nav::is_route("/help/tdh"));
    // each one a page the app's sign-in can open (routes::after_login)
    for p in
        TABS.iter().map(|t| t.route).chain(node_ui::nav::BAR_PAGES).chain(ACTIONS.iter().filter_map(|a| match a.does {
            Does::Page(p) => Some(p),
            Does::App(_) => None,
        }))
    {
        assert_eq!(node_ui::routes::after_login(node_ui::routes::Mode::Node, Some(p)), p);
    }
    // the bar's chip and its pill when a newer release is out
    assert!(node_ui::nav::is_route("/this") && node_ui::nav::is_route("/update"));
    // the Certificate, a tab until Chain and Account took its place (14 Nov)
    assert!(node_ui::nav::is_route("/certificate"));
    assert_eq!(node_ui::routes::after_login(node_ui::routes::Mode::Node, Some("/certificate")), "/certificate");
    for p in ["/keys/stop", "/leave", "", "/help/", "//network", "/network?x=1", "/settings/access"] {
        assert!(!node_ui::nav::is_route(p), "{p}");
    }
}
