# Tshell dashboard design system

The visual source of truth is `tshell-dashboard-concept.png` at 1536 × 1024. The implementation keeps the same calm, layered protection metaphor while replacing the concept's sample detections with live API data.

## Tokens

| Role | Value |
| --- | --- |
| App background | `#07131f` |
| Navigation background | `#0d1d2b` |
| Raised surface | `#132332` |
| Hairline border | `#394959` |
| Primary amber | `#f4af3d` |
| Healthy mint | `#79e0a3` |
| Main text | `#f3f5f7` |
| Muted text | `#aab6c2` |
| Danger | `#ff746c` |

Use a system Korean sans stack with deliberate 13–15 px control type, 16–18 px body type, 24–28 px section headings, and a 38–44 px status statement. Borders are 1 px, corners 8–12 px, and shadows remain subtle. Motion uses 160–220 ms easing and is removed under `prefers-reduced-motion`.

## Layout and components

- A 240 px quiet left rail owns the generated shell mark, five navigation rows, connection state, and settings.
- The desktop canvas is an open two-row layout rather than a card grid.
- The first row places a shell-segment protection visualization and status actions beside a three-row protection-layer panel.
- The second row places a chronological event rail beside a table-like quarantine region.
- Repeated primitives are limited to navigation rows, status rows, buttons, table rows, dialogs, and toggles.
- Icons use rounded 1.75 px outlines and consistent optical sizing. The central shell geometry is code-native SVG; the brand mark uses the generated transparent asset.

At narrow widths the rail becomes a top bar, primary actions stack, and table rows disclose labels rather than forcing horizontal overflow. Focus rings use amber with sufficient offset; healthy color is never the only carrier of state.

