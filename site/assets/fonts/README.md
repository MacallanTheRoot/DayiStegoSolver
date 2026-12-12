# Site fonts

The site uses Instrument Sans for prose and JetBrains Mono for commands.
Both WOFF2 files retain the Latin and Turkish letters and accents used by
the site. They load from this directory. The accompanying OFL files retain
the upstream notices and license text.

| Subset | Source | License |
| --- | --- | --- |
| `instrument-sans.woff2` | [Instrument Sans upright variable TTF](https://github.com/google/fonts/blob/1179807583d55291a13604e30b6affd988d08bb4/ofl/instrumentsans/InstrumentSans%5Bwdth%2Cwght%5D.ttf) | [OFL 1.1](instrument-sans-OFL.txt) |
| `jetbrains-mono.woff2` | [JetBrains Mono upright variable TTF](https://github.com/google/fonts/blob/1179807583d55291a13604e30b6affd988d08bb4/ofl/jetbrainsmono/JetBrainsMono%5Bwght%5D.ttf) | [OFL 1.1](jetbrains-mono-OFL.txt) |

To reproduce the subsets, start with the linked TTFs named `InstrumentSans.ttf`
and `JetBrainsMono.ttf` in a temporary directory. Use FontTools 4.65.0 with
Brotli. Keep Instrument Sans upright at normal width with weight 400–700.
Keep JetBrains Mono upright at weights 400–600. Copy the two resulting WOFF2
files to this directory.

```sh
python -m fontTools.varLib.instancer InstrumentSans.ttf wdth=100 -o instrument-fixed-width.ttf
python -m fontTools.varLib.instancer JetBrainsMono.ttf wght=400:600 -o jetbrains-site-weights.ttf
characters='U+0020-007E,U+00A0-00FF,U+011E-011F,U+0130-0131,U+015E-015F,U+0300-0304,U+0306-0308,U+0327,U+2000-200A,U+2010-2026,U+2032-2033,U+2192,U+2212'
python -m fontTools.subset instrument-fixed-width.ttf --unicodes="$characters" --flavor=woff2 --output-file=instrument-sans.woff2
python -m fontTools.subset jetbrains-site-weights.ttf --unicodes="$characters" --flavor=woff2 --output-file=jetbrains-mono.woff2
```

Keep the licenses alongside the web fonts when staging the site. System
fallbacks in [the stylesheet](../../styles.css) cover characters outside the
subset, such as emoji that may appear in a recorded terminal demo.
