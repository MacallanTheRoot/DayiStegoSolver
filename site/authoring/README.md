# Specimen authoring

These files produce assets for the hero specimen. They are not staged for
Pages. Start every recipe below from the repository root:

```sh
REPO=$(git rev-parse --show-toplevel)
```

## V2 inspection booth

Blender 4.5 LTS builds the booth model and renders a 2400 × 1080 rain
backdrop. Generate both assets from the repository root:

```sh
OUT=$(mktemp -d)
blender -b --factory-startup -noaudio --python-exit-code 1 \
  --python "$REPO/site/authoring/booth_v2.py" -- "$OUT" &&
ffmpeg -i "$OUT/rain_backdrop_v2.png" -c:v libwebp -quality 80 -pix_fmt yuv420p "$OUT/rain_backdrop_v2.webp"
```

After checking the results, copy `booth_v2.glb` and `rain_backdrop_v2.webp`
to `site/assets/`. The scene loads both files from there and the Pages
workflow includes them in its allowlist. The PNG is an intermediate.
Use `--skip-backdrop` after the Blender output directory for a model-only
update.

## three.js subset

`three-subset.js` lists the three.js exports that `../specimen-3d.js`
imports. Bundle it with three 0.187.0 and esbuild 0.28.2 in a temporary
directory outside the checkout:

```sh
cd "$(mktemp -d)"
npm init -y
npm install three@0.187.0 esbuild@0.28.2
NODE_PATH=$PWD/node_modules npx esbuild "$REPO/site/authoring/three-subset.js" \
  --bundle --format=esm --minify --legal-comments=none --target=es2020 \
  "--banner:js=/* three.js 0.187.0 subset. MIT License, Copyright © 2010-2026 three.js authors. See three-LICENSE.txt. */" \
  --outfile="$REPO/site/assets/vendor/three-0.187.0.subset.min.js"
cp node_modules/three/LICENSE "$REPO/site/assets/vendor/three-LICENSE.txt"
```

Keep the export list equal to the import list in `specimen-3d.js`.

## Baked textures

`specimen_bake.py` builds the curled sheet in Blender 4.5 LTS and renders
the contact shadow (`contact-shadow.webp`) with Cycles. It also renders a
seamless paper grain (`paper-grain.webp`) from 4D noise sampled on a torus.
The sheet dimensions and curl match `specimen-3d.js`.

Each bake writes to a fresh directory, and a failed script stops the
recipe before any asset is replaced:

```sh
OUT=$(mktemp -d)
blender -b --factory-startup -noaudio --python-exit-code 1 \
  --python "$REPO/site/authoring/specimen_bake.py" -- "$OUT" &&
ffmpeg -i "$OUT/paper-grain.png" -c:v libwebp -quality 72 -pix_fmt yuv420p "$REPO/site/assets/paper-grain.webp" &&
ffmpeg -i "$OUT/contact-shadow.png" -c:v libwebp -quality 80 -pix_fmt yuv420p "$REPO/site/assets/contact-shadow.webp"
```

## Envelope

`envelope_build.py` authors the evidence envelope in Blender 4.5 LTS: the
body with its tapered top panel and window, the window film, and the flap
outline stored open with dense rows across its crease. The runtime folds
the flap around that crease. The script also renders a seamless manila
fibre tile with Cycles. It imports helpers from `specimen_bake.py`.

```sh
OUT=$(mktemp -d)
blender -b --factory-startup -noaudio --python-exit-code 1 \
  --python "$REPO/site/authoring/envelope_build.py" -- "$OUT" &&
cp "$OUT/envelope.glb" "$REPO/site/assets/envelope.glb" &&
ffmpeg -i "$OUT/envelope-fibres.png" -c:v libwebp -quality 70 -pix_fmt yuv420p "$REPO/site/assets/envelope-fibres.webp"
```

`specimen-3d.js` reads the GLB directly (one primitive per node; positions,
normals, UVs and indices), so no glTF loader is bundled.

## Posters

`letter-closed.webp` (the sealed envelope at rest, front up: the scene's
first frame) and `letter-open.webp`
(the sheet out, ready for inspection) are the realtime scene's own frames,
read back from the transparent canvas in Firefox at 1280 × 960, device pixel
ratio 1, and encoded with `ffmpeg -c:v libwebp -quality 78 -pix_fmt
yuva420p`. Recapture them after changing the envelope or sheet camera,
lighting or materials.

## Denetim Kulübesi (prototype)

`kulube_build.py` models the hero's booth in Blender 4.5 LTS: the counter,
posts, sign board, shelves, radio, tile and red awnings; Dayı with his arms
crossed (trench-coat collar, grey side-swept hair, aviators with separate
lens meshes, a pala moustache with curled ends); the desk lamp and the tulip
tea glass. Dayı's face reads in silhouette (a broad square jaw, cheekbones,
a heavy brow, a firm chin); the pala moustache is one dense mass over the
upper lip, a core under five tapering bundles combed out to each side
that droop, gather and turn up to thin points (the right side a touch
wider and higher), with two grey streaks per side lying just under its
front surface, thick enough to stay steady on a phone; the grey hair
lies in tufts swept from a left parting; the sleeves hang from the
shoulder in U-shaped folds (`fold()`) that close up towards the elbow,
the cloth bunches on the inside of each bent elbow, the near cuff
gathers the sleeve into short folds just behind it, and the lapels roll
back towards the chest; the fine weave is the runtime's bump map, not
geometry; the runtime shades the moustache as combed hair (its bundles'
normals lean towards one rounded mass and the lamp's sheen runs along
the comb) and leans the sleeve folds' normals towards the sleeve; each
aviator lens is turned and tilted on its own, so a flash catches the two
differently. Units are inches, as in `../specimen-3d.js`; every part is one
named mesh with a planar UV and its transforms applied, and the runtime
gives each part its material by name. The script also renders the rainy
street seen past the booth.

```sh
OUT=$(mktemp -d)
blender -b --factory-startup -noaudio --python-exit-code 1 \
  --python "$REPO/site/authoring/kulube_build.py" -- "$OUT" &&
cp "$OUT/kulube.glb" "$REPO/site/assets/kulube.glb" &&
ffmpeg -i "$OUT/kulube-backdrop.png" -c:v libwebp -quality 72 -pix_fmt yuv420p "$REPO/site/assets/kulube-backdrop.webp"
```

The booth is laid out from the approved calm frame
(`Yağmurda belirginleşen pala bıyık`): the sign just above Dayı's head, the
posts at his depth, the wide counter jutting out to a lip within reach. The
runtime's booth views are explicit camera poses (`BOOTH` in
`../specimen-3d.js`), fitted to that frame by least squares on the sign, the
aviators, the moustache, the envelope's edges and the counter lip.

`kulube.webp` (1920 × 1200) and `kulube-mobile.webp` (780 × 1688) are the
live scene's own first frame at 1440 × 900 and 390 × 844, device pixel ratio
2, read back with the stage's edge mask switched off; they are the first
paint and the view without WebGL.

The subset adds `PointLight`, `LineSegments`, `LineBasicMaterial`,
`AdditiveBlending` and `Color` for the booth's lights, rain and lightning.

`night_watch.py` is the earlier night-desk study (a still of Dayı's
profile, the tea and the pencil line); its renders are no longer used.
