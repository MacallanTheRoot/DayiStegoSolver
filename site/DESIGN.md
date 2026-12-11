# Dayı site identity

Use the dark terminal identity for both languages. The near-black blue-green
palette keeps explanatory text quiet, with phosphor green for navigation,
prompts and primary actions. Amber identifies a reported flag or a caution,
with a written label for each. The original mark combines a broken scan
frame and a curved D around a single amber sample. Use it with the
`Dayı Stego Solver` name. When the adjacent text supplies the name, give the
image an empty alt attribute.

The [content inventory](content-inventory.md) governs which observations
the site describes. The Turkish copy can use Dayı's warm voice. English
copy stays direct. Keep `Dayı` with the dotless `ı` in both.

## Type and rhythm

| Role | Token | Usage |
| --- | --- | --- |
| Display and titles | `--font-prose`, `--text-display`, `--text-section`, `--text-heading` | Instrument Sans at 600–700 with `--leading-heading`. Let Turkish headings wrap and keep their accents visible. |
| Body and supporting text | `--font-prose`, `--text-body`, `--text-lead`, `--text-small` | Instrument Sans at 400–600 with `--leading-prose`. Keep long copy within `--measure-prose`. |
| Commands and report keys | `--font-code`, `--text-small`, `--leading-code` | JetBrains Mono at 400–600. Keep long commands horizontally scrollable in their own block. |
| Layout | `--page-width`, `--page-gutter`, `--section-gap` | Use a 4 px spacing base, responsive gutters, and larger gaps between sections. Use the shared panel and control tokens for inset spacing. |

Both fonts are self-hosted [OFL subsets](assets/fonts/README.md). Use
sentence case for prose and labels. If uppercase is necessary, preserve
language-aware casing for `i`, `ı`, `İ` and `I`.

## Color roles and states

- Use `--color-text` and `--color-text-muted` on the page, surface or raised
  surface. Use the link tokens for underlined inline links, including their
  hover and active states.
- Pair primary actions with `--action-text` in every state. Use
  `--color-control-border` for a boundary that identifies an interactive
  control. The lower-contrast `--color-divider` is for decorative panel borders
  and separators. Use the control size token for at least a 44 px target at
  the default root text size.
- Give keyboard focus the shared cyan ring and offset. Keep a strip of
  the surrounding dark surface between the ring and a filled action. The
  tested focus pairs assume the ring is adjacent to those dark surfaces.
- On the dark terminal surface, use the terminal prompt and flag tokens.
  Include written labels for flag, caution and error states. Preserve status
  and code text as selectable content.

The planned text pairs measure at least 7.31:1 and the planned non-text
pairs at least 4.43:1. These exceed the AA thresholds of 4.5:1 for normal
text and 3:1 for relevant control boundaries and visual states.
[WCAG 2.2 text contrast](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) ·
[Non-text contrast](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)

The report sheet is the one light surface: `#142224` text (13.39:1), muted
`#4b5b58` (5.85:1) and links `#0b6650` (5.67:1) on `#eee8da`; its focus ring
uses the text colour. The arrival tint `#e4d9bf` keeps links at 4.94:1 and
its ochre marker `#8c5d0a` at 4.06:1. The finding stays an amber highlight
with dark text (12.88:1), as in the specimen.

Recheck contrast for any pairing outside the roles above. Layout, focus
visibility, keyboard navigation and responsive bilingual QA depend on the
implemented site.

## Hero specimen

The envelope and its listing are the warm elements of the first screen.
The stage has no card: the canvas is transparent over a soft pool of light
that fades into the page colour, and the desk only adds shadows. The
envelope is manila; its seal and the small mark on its front carry the
Dayı mark. The forward choice at each point (turn, pull out, inspect) has
the mint border; the other choice is plain. In the
specimen, a space is a neutral round dot (`--ink-200` in HTML) and a tab is a
sky-blue arrow (`--sky-300`), so shape and colour both tell them apart.
Mint frames the selected row, as it marks selection elsewhere. Amber is kept
for the decoded bytes and the reported flag.
