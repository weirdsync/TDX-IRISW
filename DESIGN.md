# Dashboard notes

The dashboard is a dense console for runtime and snapshot work. Flat surfaces, thin borders, monospace for data, one teal accent. No gradients, glass, glow, or external assets/fonts.

## Themes and color

Dark is the default; the toggle writes `data-theme` on `<html>` and saves it. Light uses the same layout and tokens.

Tokens live in `irisw/assets/web/styles.css`.

| Token | Dark | Light | Used for |
|---|---|---|---|
| `--bg` | `#0f1216` | `#eef0f3` | app background |
| `--panel` | `#161b21` | `#ffffff` | sidebar, panels |
| `--panel-2` | `#1c222a` | `#f5f6f8` | inputs, nested rows |
| `--panel-3` | `#222a33` | `#eceff2` | hover, raised controls |
| `--ink` | `#e7ebf0` | `#171c23` | main text |
| `--ink-2` | `#b7c0cb` | `#3c4652` | secondary text |
| `--muted` | `#8a95a3` | `#657181` | labels, metadata |
| `--line` | `#2a323d` | `#d7dce3` | borders |
| `--line-2` | `#38424f` | `#c2c9d3` | stronger borders |
| `--accent` | `#3ec8bd` | `#0b6e69` | actions, active state, focus |
| `--accent-ink` | `#062522` | `#ffffff` | text on accent |
| `--accent-soft` | `#143632` | `#d9efec` | selected chips |
| `--ok` | `#5cbd7f` | `#1e7a41` | connected, success |
| `--warn` | `#e2a93f` | `#8a5a05` | experimental, pending |
| `--bad` | `#f0736a` | `#b3261e` | errors, rejected queries |
| `--info` | `#7fb2f0` | `#1e5fa8` | notices |
| `--code-bg` | `#0d1218` | `#f2f4f7` | code, JSON, hex, logs |

Corners are 5px except pills and status dots. Body is 13px system sans; data uses a 12px system monospace stack. Section labels are 10px uppercase with 0.09em tracking.

## Layout

Sidebar is 218px on desktop, grouped into Inspect, Data, and Tools, with theme toggle and state-directory tag. Top bar holds view title, target selector, global search, and status pills.

Panels stack in one column with 12 to 14px gaps. Summary cards use 2/3/4-column grids where they fit. Split panes put a list left and detail right. Below 1100px grids and split panes collapse to one column and the detail pane stops sticking. Below 820px the sidebar becomes a drawer opened by Menu, and the target selector and search each take their own row.

## Components

- Panels: bordered surface with optional title row, action, and body.
- Tabs: segmented row used for JSON/XML/raw views in detail panels.
- Pills and dots: server, root, runtime, package, and plugin state. Dots always sit next to text labels.
- Target selector: native select filled from `/api/targets`, showing package, Android user, and clone/running notes. Changing it calls `/api/target/select`, toasts, and reloads the current view.
- Tables: dense rows with 1px separators, sticky header only inside scrolling tables, horizontal scroll in the panel when needed.
- Data viewer (`dataView` in `core.js`): expandable JSON tree with dotted keys, raw JSON/XML view, synthesized account XML tab, copy buttons, collapse long arrays after a limit with a show-more control.
- Hex table: offset, hex bytes, ASCII, plus file picker and byte length in Media.
- Code editors: monospace textarea with lint status for scripts and plugin metadata.
- Toasts: bottom-right notices with left border colored by ok/warn/bad. Client errors stay in session history and show in Logs.
- Async states: every async view has a loading line, empty state with reason/action, or error state with Retry. Nothing is filled with fake data.

## Constraints

- Native controls, `aria-current` on active nav, `aria-live="polite"` on pills and toasts, visible `:focus-visible` outline.
- State never relies on color alone.
- `prefers-reduced-motion` disables the spinner animation.
- CSP is `script-src 'self'`; no inline scripts or event handlers. DOM is built with `h()` and `textContent`. `style-src` permits inline style attributes for compact layout.
- Buttons do what their labels say. No placeholder actions.
