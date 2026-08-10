//! ASCII art banner.
//!
//! The shell plates are the product's whole metaphor: independent layers, none
//! of which is claimed to be complete on its own. The banner carries the same
//! scope statement the dashboard and docs do, so someone who only ever sees a
//! terminal still learns what this does and does not do.

/// Tortoise shell drawn from the plated dome of the Tshell mark.
///
/// A dome narrows toward the top, so the rows are deliberately different
/// widths. What must hold is that every row is centred on the same axis;
/// `banner_rows_share_one_centre_axis` enforces that, because the drift is
/// invisible in source and obvious in a terminal.
pub const LOGO: &str = r"
       ___________________
     ,'                   `.
   ,'    (_)   (_)   (_)    `.
  /   (_)   (_)   (_)   (_)   \
 |       (_)   (_)   (_)       |
 |    (_)   (_)   (_)   (_)    |
  \      (_)   (_)   (_)      /
   `.       (_)   (_)       ,'
     `.___________________,'
";

/// One-line identity for compact output.
pub const WORDMARK: &str = "Tshell Endpoint Security";

/// The claim boundary, kept next to the logo so it travels with it.
pub const SCOPE_NOTICE: &str = concat!(
    "Portable user-space agent: bounded static scanning, periodic file\n",
    "observation, and reversible quarantine. Not a kernel pre-execution\n",
    "blocker, and not a replacement for a full anti-malware product."
);

/// Full startup banner.
pub fn startup_banner(version: &str) -> String {
    format!(
        "{LOGO}\n  {WORDMARK} v{version}\n\n{}\n",
        indent(SCOPE_NOTICE, "  ")
    )
}

fn indent(text: &str, prefix: &str) -> String {
    text.lines()
        .map(|line| format!("{prefix}{line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_is_pure_ascii_and_rectangular() {
        // Non-ASCII would render as mojibake on a legacy Windows console, which
        // is exactly where a terminal banner is most likely to be seen.
        assert!(
            LOGO.is_ascii(),
            "logo must stay ASCII so it survives any console code page"
        );
        assert!(SCOPE_NOTICE.is_ascii());

        // Keep it inside a conservative 80-column terminal.
        for line in LOGO.lines().chain(SCOPE_NOTICE.lines()) {
            assert!(
                line.len() <= 72,
                "line exceeds a conservative terminal width: {line:?}"
            );
        }
    }

    #[test]
    fn banner_rows_share_one_centre_axis() {
        // Doubled so an odd-width row lands on a whole number too.
        let centres: Vec<(usize, &str)> = LOGO
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                let first = line.find(|c: char| !c.is_whitespace()).unwrap_or(0);
                let last = line.trim_end().len().saturating_sub(1);
                (first + last, line)
            })
            .collect();
        assert!(centres.len() > 4, "logo should have several rows");
        let (axis, _) = centres[0];
        for (doubled, line) in &centres {
            assert_eq!(
                *doubled,
                axis,
                "row is off the shell's centre axis by {} columns: {line:?}",
                (*doubled as isize - axis as isize) as f32 / 2.0
            );
        }
    }

    #[test]
    fn startup_banner_states_the_scope_and_version() {
        let banner = startup_banner("1.2.3");
        assert!(banner.contains("Tshell Endpoint Security v1.2.3"));
        // The limits must never be separable from the branding.
        assert!(banner.contains("Not a kernel pre-execution"));
        assert!(banner.contains("reversible quarantine"));
    }
}
