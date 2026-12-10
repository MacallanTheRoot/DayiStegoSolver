# Specimen authoring

These files produce assets for the hero specimen. They are not staged for
Pages.

## three.js subset

`three-subset.js` lists the three.js exports that `../specimen-3d.js`
imports. Bundle it with three 0.187.0 and esbuild 0.28.2 in a temporary
directory outside the checkout:

```sh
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

```sh
blender -b --factory-startup -noaudio --python site/authoring/specimen_bake.py -- "$OUT"
ffmpeg -i "$OUT/paper-grain.png" -c:v libwebp -quality 72 -pix_fmt yuv420p site/assets/paper-grain.webp
ffmpeg -i "$OUT/contact-shadow.png" -c:v libwebp -quality 80 -pix_fmt yuv420p site/assets/contact-shadow.webp
```

## Static image

`specimen-opening.webp` is the realtime scene's opening frame, captured in
Firefox from a 1280 × 640 host at device pixel ratio 1 and encoded with
`ffmpeg -c:v libwebp -quality 82`. Recapture it after changing the opening
camera, lighting or materials.
