---
name: BlastRadius Studio
description: A carbon-dark evidence workbench for understanding repository changes.
colors:
  code: "#38bdf8"
  configuration: "#f59e0b"
  boundary: "#10b981"
  advisory: "#ef6666"
  history: "#e879f9"
  dependency: "#a6b2c8"
  canvas: "#0b0d10"
  panel: "#12151b"
  chrome: "#11151b"
  inspector: "#12161d"
  elevated: "#181c24"
  border: "#232936"
  text: "#e9edf5"
  muted: "#a5b2c8"
  action-fill: "#afdfff"
  action-text: "#0c2739"
  action-hover: "#d4eeff"
  focus: "#77d2fb"
  navigation: "#171d26"
  navigation-selected: "#283545"
  navigation-text: "#daedff"
  evidence: "#18212d"
  evidence-border: "#2a3748"
  evidence-text: "#ccd9e9"
  ghost: "#211c2c"
  ghost-border: "#483354"
  ghost-text: "#ddc2e9"
  dialog: "#151e2b"
  dialog-border: "#45627c"
  field: "#131e2b"
  field-border: "#34465c"
  secondary-action: "#1e2b3a"
  secondary-action-border: "#3a5067"
  secondary-action-text: "#b9d9ed"
typography:
  title:
    fontFamily: '"Inter Variable", sans-serif'
    fontSize: "21px"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "-0.035em"
  inspector-title:
    fontFamily: '"Inter Variable", sans-serif'
    fontSize: "17px"
    fontWeight: 550
    lineHeight: 1.4
    letterSpacing: "-0.025em"
  body:
    fontFamily: '"Inter Variable", sans-serif'
    fontSize: "13px"
    fontWeight: 400
  label:
    fontFamily: '"Inter Variable", sans-serif'
    fontSize: "11px"
    fontWeight: 400
  action-label:
    fontFamily: '"Inter Variable", sans-serif'
    fontSize: "11px"
    fontWeight: 600
  code:
    fontFamily: '"JetBrains Mono Variable", monospace'
    fontSize: "10px"
    lineHeight: 1.7
  metric:
    fontFamily: '"JetBrains Mono Variable", monospace'
    fontSize: "21px"
    fontWeight: 450
  micro:
    fontFamily: '"JetBrains Mono Variable", monospace'
    fontSize: "9px"
rounded:
  badge: "3px"
  small: "4px"
  control: "5px"
  scenario: "6px"
  cluster: "7px"
  floating: "8px"
  dialog: "12px"
spacing:
  tiny: "4px"
  control-gap: "7px"
  small: "8px"
  medium: "12px"
  large: "16px"
  panel: "20px"
  section: "24px"
components:
  button-primary:
    backgroundColor: "{colors.action-fill}"
    textColor: "{colors.action-text}"
    typography: "{typography.action-label}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
  button-secondary:
    backgroundColor: "{colors.secondary-action}"
    textColor: "{colors.secondary-action-text}"
    rounded: "{rounded.control}"
    padding: "8px 13px"
  field:
    backgroundColor: "{colors.field}"
    textColor: "{colors.text}"
    rounded: "{rounded.control}"
    padding: "8px"
    width: "100%"
  mode-navigation:
    backgroundColor: "{colors.navigation}"
    rounded: "{rounded.cluster}"
    padding: "3px"
  entity-chip:
    textColor: "{colors.configuration}"
    rounded: "{rounded.small}"
    padding: "3px 6px"
  evidence-step:
    backgroundColor: "{colors.evidence}"
    textColor: "{colors.evidence-text}"
    rounded: "{rounded.small}"
    padding: "7px 10px"
  ghost-warning:
    backgroundColor: "{colors.ghost}"
    textColor: "{colors.ghost-text}"
    rounded: "{rounded.control}"
    padding: "11px"
  command-search:
    backgroundColor: "{colors.dialog}"
    textColor: "{colors.text}"
    rounded: "{rounded.dialog}"
    width: "660px"
---

# Design System: BlastRadius Studio

## Overview

**Creative North Star: "The Evidence Workbench"**

Keep the approved dark developer-tool direction from
`docs/plan/06_FRONTEND_UX_AND_DESIGN_SPEC.md`. The studio is a precise carbon-dark
workbench: quiet surrounding controls, a generous graph workspace and an inspector
that makes relationships readable. Sans-serif interface text and monospace evidence
separate navigation from technical detail without competing with the graph.

The system's signature is a selected entity and its explainable neighborhood. Layer
colors identify the kind of evidence; borders and tonal surfaces organize controls.
Status, provenance and uncertainty remain visible. The current implementation in
`web/src/styles.css` and `web/src/App.tsx` supplies the tokens above; the surface's
specific composition remains in `.impeccable/surfaces/studio.md`.

**Key Characteristics:**

- Carbon surfaces with restrained blue-grey separation.
- Compact controls around a graph-first workspace.
- Stable semantic colors for code, configuration, boundaries, advisories and history.
- Monospace paths, metrics and Cypher paired with a readable sans interface.
- Measured state and explicit uncertainty instead of decorative certainty.

## Colors

Cool carbon neutrals support a cyan-led interface and a persistent evidence palette.
The frontmatter is the normative palette; shades below are named by their role.

### Primary

- **Code cyan:** code entities, graph selection, input carets and checkbox emphasis.
- **Ice action:** the primary action fill, with dark ink text and a lighter hover state.
- **Focus cyan:** the visible keyboard outline, distinct from the selected graph node.

### Secondary

- **Configuration amber:** services and environment keys.
- **Advisory coral:** vulnerability entities and potential exposure; the implementation
  uses the softer coral token rather than the provisional seed's harsher red.

### Tertiary

- **Boundary jade:** endpoints and SQL/Protobuf contracts.
- **History orchid:** co-change evidence and historical warnings.

### Neutral

- **Carbon canvas:** the graph background and deepest workspace surface.
- **Panel, chrome and inspector:** adjacent dark tones separate navigation and evidence.
- **Elevated carbon:** option menus and raised containers.
- **Blue-grey border:** structural dividers; it is not a substitute for a focus outline.
- **Frost text and muted slate:** primary reading and supporting labels.
- **Dependency slate:** packages remain visible without implying a security state.

**The Evidence Color Rule.** Color describes an evidence category or a real state;
never use boundary green to imply that an unobserved advisory is safe.

## Typography

**Interface Font:** Inter Variable with a sans-serif fallback.
**Code and Data Font:** JetBrains Mono Variable with a monospace fallback.

The pairing feels technical without turning the entire interface into a terminal.
Use sans text for tasks and explanations; use monospace for identities, paths,
query text, timings, commit evidence and compact metrics.

- **Workspace title:** the title token; the wide layout increases it to 25px.
- **Inspector title:** the inspector-title token, wrapping long identifiers.
- **Interface body:** the body token; operational descriptions commonly step down
  to 10–12px with line heights of 1.5–1.8.
- **Control labels:** the label token; primary actions use the heavier action-label
  token. Selected state is communicated by tone and fill rather than a large change
  in size.
- **Code:** the code token, with wrapping or local scrolling for long evidence.
- **Metrics:** the metric token; numbers remain distinct from their smaller labels.
- **Micro metadata:** the micro token for paths, query reasons and status details.

**The Two Voices Rule.** Keep prose and navigation in the sans face; technical
identity and measured data use the mono face.

## Layout

The desktop application fills the viewport (`100dvh`) with a 64px application bar,
a flexible work area and a 27px status bar. Its default three-column workspace uses
a 242px scenario rail, a flexible canvas and a 350px inspector. The canvas stays
flexible rather than being constrained to a marketing-page maximum width.

At 1700px and wider, side columns expand to 270px and 390px. At 1250px and below,
they contract to 215px and 320px. At 1080px and below, the scenario rail becomes an
explicitly opened 255px overlay. At 820px and below, the inspector becomes an
explicitly opened 350px overlay capped at 95% of the available width. Closed overlays
leave both layout and keyboard navigation. At 550px and below, the application bar
wraps to 108px and mode controls compress while preserving the graph.

The implementation uses a 4px-oriented rhythm with optical intermediate values:
7px control gaps, 8–13px button padding, 17–25px panel insets and 24–26px section
spacing. Preserve the observed component padding rather than forcing every value
onto an invented strict scale. The graph's dotted background uses a 23px repeat.
The command dialog is 660px wide at most and fits within the viewport.

## Elevation & Depth

Most depth comes from tonal layering, 1px structural borders and the selected state.
Shadows belong to detached graph controls, popovers, notifications, command search
and narrow-screen overlays. The graph and static side panes do not become a grid
of floating cards. Exact shadow values are carried in `.impeccable/design.json`.

Color changes on buttons and links use 160ms transitions. The loading spinner has a
one-second linear loop. Reduced-motion rules remove transitions, stop that spinner
and reduce other animations to a single near-instant cycle.

**The Grounded Surface Rule.** Use tonal separation for persistent layout; reserve
strong shadows for controls or surfaces that float above it.

## Shapes

The form language is compact, gently rounded and precise. Small badges use 3–4px
corners, ordinary controls 5px, scenario rows 6px, control groups 7px and detached
controls 8px. Command search uses 12px corners, reduced to 9px on the phone layout.
One-pixel borders describe structure; keyboard focus uses a separate 2px outline
with a 3px offset. Circular dots identify a layer or observed status.

## Components

### Buttons

Primary actions use ice fill, dark ink and a minimum height of 34px. Secondary
actions use a dark blue surface and a visible border. Both use 8px by 13px padding,
5px corners and 11px labels. Hover changes their fill. Disabled actions reduce
opacity to 0.45 and use the existing waiting cursor. Icon controls remain compact
and retain accessible names in their actual application context.

### Fields

File filtering uses a dark filled field with a blue-grey stroke, 5px corners and
8px padding. Query editing uses the mono face, 12px padding and a minimum height
of 145px. Placeholder text remains readable; all meaningful text fields keep a
visible focus treatment. Search's input is visually integrated into its dialog.

### Navigation

The four-mode segmented navigation uses a dark inset group, a 1px border and 7px
corners. Buttons have 4px corners; the selected button gains a blue-grey fill and
brighter text. Scenario rows use a cyan-tinted selected surface and border. These
states identify the current operation and target, not an analytical result.

### Entity Chips

Entity labels use a mono face, 4px corners and a current-color outline. Their text
and border take the entity's semantic color. Package chips stay neutral; advisory
chips retain their uncertainty independently of selection.

### Evidence Steps

Evidence steps are small inset containers with a muted border, a category label,
readable relationship text and a mono source location. Expandable path rows lead to
these steps. Preserve the distinction between the relationship and where it was
observed. Long names wrap within the inspector instead of widening the workspace.

### Historical Warnings

Ghost-coupling containers use a muted orchid surface and border. Their summary
pairs the related file with directional confidence; expanded content shows actual
support and commit evidence. They remain visually distinct from static dependencies.

### Command Search

Command search uses a detached dark dialog with a structural shadow, readable input,
semantic preset chips, keyboard guidance and compact result reasons. Hover and
keyboard-highlighted rows share one selected treatment. It is an operational chooser,
not a decorative search hero.

## Do's and Don'ts

### Do:

- **Do** preserve the approved carbon-dark developer-tool direction.
- **Do** use semantic color consistently across graph nodes, labels and evidence.
- **Do** keep keyboard focus visible and honor reduced motion.
- **Do** wrap identifiers and disclose scoped or incomplete data.
- **Do** display engine-derived timings and actual relationship evidence.

### Don't:

- **Don't** turn historical association into a proven dependency through its styling.
- **Don't** color an unobserved advisory green or label it safe.
- **Don't** replace the graph workspace with a decorative dashboard of metrics.
- **Don't** introduce a second font pairing or a competing accent palette.
- **Don't** hide long identifiers by expanding the entire application beyond the viewport.
