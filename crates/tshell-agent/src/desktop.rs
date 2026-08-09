//! Native desktop window for the Tshell dashboard.
//!
//! This hosts the existing dashboard in an operating-system window using the
//! platform's own webview (WebView2, WKWebView, WebKitGTK). It is deliberately
//! **not** a hand-written native widget interface, and it is not a browser
//! either: there is no address bar, no tabs, no extensions, and no profile
//! shared with the user's browsing.
//!
//! Hosting it this way is also a security improvement over the browser flow.
//! The bootstrap token is injected into the page before it loads instead of
//! travelling through a URL fragment, so it never reaches browser history, a
//! session-restore file, or another extension's view of the tab.

use std::net::SocketAddr;

use anyhow::{Context, Result};
use tao::{
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::WindowBuilder,
};
use wry::{NewWindowResponse, WebViewBuilder};

const WINDOW_TITLE: &str = "Tshell Endpoint Security";
const DEFAULT_WIDTH: f64 = 1180.0;
const DEFAULT_HEIGHT: f64 = 820.0;
/// Below this the dashboard switches to its mobile layout, which is still
/// usable, so it is a reasonable floor rather than an arbitrary one.
const MIN_WIDTH: f64 = 360.0;
const MIN_HEIGHT: f64 = 520.0;

/// The origin the window is allowed to occupy, always an explicit loopback
/// address supplied by the already-validated server configuration.
fn window_origin(bind: SocketAddr) -> String {
    format!("http://{bind}")
}

/// Build the script that hands the token to the dashboard.
///
/// The token is serialised as a JSON string so an operator-provided value
/// containing a quote or backslash cannot terminate the literal and inject
/// script into the page.
fn token_bootstrap_script(token: &str) -> String {
    let literal = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_owned());
    format!("window.__TSHELL_TOKEN__ = {literal};")
}

/// True when the webview may navigate to `url`.
///
/// The dashboard is a single-page app that only ever talks to its own origin.
/// Anything else, including a link rendered from scanned file content, must not
/// be able to move this window somewhere the token would be sent.
fn is_allowed_navigation(url: &str, origin: &str) -> bool {
    if url == origin {
        return true;
    }
    url.strip_prefix(origin)
        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('#') || rest.starts_with('?'))
}

/// Open the dashboard window and run the event loop.
///
/// This blocks until the window is closed and then returns, at which point the
/// caller is expected to shut the agent down.
pub fn run_window(bind: SocketAddr, token: &str) -> Result<()> {
    let origin = window_origin(bind);
    let event_loop = EventLoopBuilder::new().build();
    let window = WindowBuilder::new()
        .with_title(WINDOW_TITLE)
        .with_inner_size(tao::dpi::LogicalSize::new(DEFAULT_WIDTH, DEFAULT_HEIGHT))
        .with_min_inner_size(tao::dpi::LogicalSize::new(MIN_WIDTH, MIN_HEIGHT))
        .build(&event_loop)
        .context("cannot create the Tshell desktop window")?;

    let navigation_origin = origin.clone();
    let _webview = WebViewBuilder::new()
        .with_url(&origin)
        .with_initialization_script(token_bootstrap_script(token))
        // Developer tools would expose the injected token, so they are only
        // available in a debug build.
        .with_devtools(cfg!(debug_assertions))
        .with_navigation_handler(move |url| is_allowed_navigation(&url, &navigation_origin))
        // A popup would be a second window without the navigation handler or
        // the injected token, so there is never a reason to allow one.
        .with_new_window_req_handler(|_url, _features| NewWindowResponse::Deny)
        .build(&window)
        .context("cannot create the system webview; on Linux this needs WebKitGTK, and on Windows the Edge WebView2 runtime")?;

    tracing::info!(%origin, "Tshell desktop window opened");
    event_loop.run(move |event, _target, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            tracing::info!("Tshell desktop window closed; shutting down");
            *control_flow = ControlFlow::Exit;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_escaped_into_a_javascript_string_literal() {
        let script = token_bootstrap_script("plain-token-value");
        assert_eq!(script, "window.__TSHELL_TOKEN__ = \"plain-token-value\";");

        // The invariant is that the token survives as data. A token containing
        // a quote must stay one string literal rather than closing it and
        // appending statements, so parse the literal back and compare.
        for hostile in [
            "a\";window.evil=1;//",
            "back\\slash",
            "new\nline",
            "</script><script>alert(1)</script>",
        ] {
            let script = token_bootstrap_script(hostile);
            let literal = script
                .strip_prefix("window.__TSHELL_TOKEN__ = ")
                .and_then(|rest| rest.strip_suffix(';'))
                .expect("script keeps its expected shape");
            let parsed: String =
                serde_json::from_str(literal).expect("the literal is a single valid string");
            assert_eq!(parsed, hostile, "the token must survive escaping unchanged");

            // No raw quote may appear between the delimiters.
            let inner = &literal[1..literal.len() - 1];
            let mut previous = '\0';
            for character in inner.chars() {
                assert!(
                    character != '"' || previous == '\\',
                    "unescaped quote would terminate the literal: {literal}"
                );
                previous = if previous == '\\' { '\0' } else { character };
            }
        }
    }

    #[test]
    fn navigation_is_confined_to_the_loopback_origin() {
        let origin = window_origin("127.0.0.1:8765".parse().unwrap());
        assert_eq!(origin, "http://127.0.0.1:8765");

        assert!(is_allowed_navigation("http://127.0.0.1:8765", &origin));
        assert!(is_allowed_navigation("http://127.0.0.1:8765/", &origin));
        assert!(is_allowed_navigation(
            "http://127.0.0.1:8765/#/events",
            &origin
        ));
        assert!(is_allowed_navigation(
            "http://127.0.0.1:8765/api/status",
            &origin
        ));

        // A different host, port, or scheme is a different origin, and the
        // prefix check must not be fooled by an appended hostname.
        assert!(!is_allowed_navigation("http://127.0.0.1:8766/", &origin));
        assert!(!is_allowed_navigation("https://127.0.0.1:8765/", &origin));
        assert!(!is_allowed_navigation("http://evil.example/", &origin));
        assert!(!is_allowed_navigation(
            "http://127.0.0.1:8765.evil.example/",
            &origin
        ));
        assert!(!is_allowed_navigation("file:///etc/passwd", &origin));
        assert!(!is_allowed_navigation("javascript:alert(1)", &origin));
    }
}
