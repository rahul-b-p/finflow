---
name: finflow-design-kit
description: Use the FinFlow design kit to implement or review a specific frontend theme, component, screen, or UI state. Maps Member, Admin, and Sign-in work to the matching desktop and mobile SVGs and consults the prototype only when interaction details are needed.
---

# FinFlow Design Kit

All paths below are relative to the FinFlow repository root.

1. Identify the requested deliverable and scope before opening references. For a theme-only task, change shared styling and theme tokens only; do not build screens, routes, or interactions. For a component or screen, limit the work to the requested workspace, screen, and states. If the target cannot be inferred from the request and repository, ask which screen or component to use.
2. Locate the relevant references in `sources/FinFlow-design-kit/Screen-map.csv`. Search by screen title, prototype route, or requirement ID, then pick the matching workspace and state. Open only the two SVG paths from that row, relative to `sources/FinFlow-design-kit/`: Desktop is 1440 px and Mobile is 390 px. Inspect both to distinguish shared visual rules from viewport-specific layout. For a theme-only task, sample representative exports instead of walking the screen map. If an SVG cannot be previewed, inspect its text, fills, strokes, and geometry; don't claim visual verification.
3. Use `sources/FinFlow-design-kit/Readme.md` for handoff notes. Consult the relevant section of `sources/FinFlow-design-kit/FinFlow.html` for interactions not visible in SVGs, only if the task needs them. For example, map a login task to `#login` and the two `Sign-in/48-login.svg` exports, not the whole sign-in flow. Prototype routes, data, and interactions are illustrative: use the approved feature spec and OpenAPI contract for real routes, data, and behavior. Do not reuse demo data, mock authentication, or preview-only controls in application code.
4. Reuse `frontend/src/theme.css` (`--ff-*` tokens, Georgia headings, Arial body) and existing React components. Build with semantic, accessible, responsive markup; use the SVGs as references, not as rendered page backgrounds or replacement markup. Add new shared tokens only if the task calls for a style that will be reused. Leave the design kit, unrelated screens, and backend unchanged unless explicitly in scope.
5. For frontend edits, run `npm test` and `npm run build` in `frontend/`. If visual review is possible, compare the requested surface at both reference widths and check the keyboard focus path for interactive UI. In the handoff, list the specific references used and say what was verified or could not be checked.
