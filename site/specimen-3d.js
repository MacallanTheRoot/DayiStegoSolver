// Realtime specimen for whitespace-positive.txt. Loaded on demand by specimen.js.
// The scene is a pure function of `state`, so a replay can restart at any point.
import {
  WebGLRenderer, Scene, PerspectiveCamera, Group, Mesh, InstancedMesh, Object3D,
  PlaneGeometry, CylinderGeometry, ExtrudeGeometry, Shape,
  MeshStandardMaterial, MeshBasicMaterial, CanvasTexture, Texture,
  HemisphereLight, SpotLight, Vector3, Color, MathUtils,
  SRGBColorSpace, NoColorSpace, PCFShadowMap, NeutralToneMapping, RepeatWrapping,
} from "./assets/vendor/three-0.187.0.subset.min.js";

// Fixture facts (benchmarks/generate.py, sha256 2341d4ab…cc730). The sentence
// is followed by 208 spaces and tabs; Dayı reports the decoder
// text_stego:whitespace>binary with trailing-space-vs-tab, 8-bit, msb-first,
// mapping=zero-one (space 0, tab 1).
const SENTENCE = "An original synthetic observation.";
const RUN = "sTsssTTssTssTTsssTsssssTsTsssTTTsTTTTsTTsTTsssTssTTssTsTsTTsTTTssTTsssTTsTTsTssssTTsTTsTsTTssssTsTTTssTssTTsTsTTsTsTTTTTsTTTsTTTsTTsTssssTTsTssTsTTTsTsssTTssTsTsTTTssTTsTTTsssssTTssssTsTTsssTTsTTssTsTsTTTTTsT";
const DECODED = [...Array(RUN.length / 8)].map((_, byte) =>
  String.fromCharCode(parseInt(RUN.slice(byte * 8, byte * 8 + 8).replace(/s/g, "0").replace(/T/g, "1"), 2)));
const DECODER = "text_stego:whitespace>binary";

// Continuous-form listing paper, in inches: 14.875 × 11, 132 columns at
// 10 cpi, 6 lines per inch. x runs right, z runs down the page, y is up.
const PAGE = { w: 14.875, h: 11 };
const COLUMNS = 132;
const CELL = 0.1;
const LINE = 1 / 6;
const LEFT = (PAGE.w - COLUMNS * CELL) / 2;
const ROW_Z = [2.0, 2.0 + LINE];
const HEADER_Z = 1.0;
const OUTPUT_Z = 2.0 + LINE * 3;
const FLAG_Z = 2.0 + LINE * 5.4;
const CURL_START = 11.2;
const curl = (x) => (x > CURL_START ? 0.42 * ((x - CURL_START) / (PAGE.w - CURL_START)) ** 2.2 : 0);

const cells = [...RUN].map((symbol, index) => {
  const column = SENTENCE.length + index;
  const row = Math.floor(column / COLUMNS);
  const x = LEFT + ((column % COLUMNS) + 0.5) * CELL;
  return { symbol, index, byte: Math.floor(index / 8), x, z: ROW_Z[row], selected: index < 16 };
});
const SELECTED = { x0: cells[0].x - CELL / 2, x1: cells[15].x + CELL / 2, z: ROW_Z[0] };

const INK = "#1d2a2b";
const DECODE_INK = "#9a4b12";
// The desk never falls below the card panel colour, so the canvas blends into the page.
const PANEL = "#102023";
const COLORS = { paper: "#f5f1e6", desk: "#0f1d1f", space: "#8db4ad", tab: "#3d8fe6", band: "#1fae7e" };

export const FRAMES = {
  opening: { target: [3.55, 0, 1.78], fit: [6.6, 2.7], az: -0.3, el: 0.92 },
  row: { target: [SELECTED.x0 + 0.45, 0, SELECTED.z + 0.02], fit: [2.5, 0.75], az: -0.28, el: 0.7 },
  resolve: { target: [3.75, 0, 2.5], fit: [6.6, 2.0], az: -0.16, el: 1.0 },
};
// Narrow stages (4:3 on phones) frame less width and more depth.
export const COMPACT_FRAMES = {
  opening: { target: [2.75, 0, 1.72], fit: [4.3, 2.6], az: -0.3, el: 0.95 },
  row: { target: [SELECTED.x0 + 0.78, 0, SELECTED.z + 0.03], fit: [2.15, 0.9], az: -0.24, el: 0.8 },
  resolve: { target: [3.3, 0, 2.55], fit: [6.0, 2.3], az: -0.14, el: 1.02 },
};
const shotsFor = (aspect) => {
  const frames = aspect < 1.6 ? COMPACT_FRAMES : FRAMES;
  return [frames.opening, frames.row, frames.resolve];
};

const ease = (t) => t * t * (3 - 2 * t);
const clamp01 = (t) => Math.min(1, Math.max(0, t));

function canvas(width, height) {
  const element = document.createElement("canvas");
  element.width = width;
  element.height = height;
  return element;
}

function paperTexture(grain) {
  const scale = 2048 / PAGE.w;
  const element = canvas(2048, Math.round(PAGE.h * scale));
  const context = element.getContext("2d");
  context.fillStyle = COLORS.paper;
  context.fillRect(0, 0, element.width, element.height);
  // Faint green bars every half inch inside the tear-off strips.
  context.fillStyle = "rgba(96, 156, 120, 0.075)";
  for (let z = 0.5; z < PAGE.h - 0.25; z += 1) {
    context.fillRect(0.5 * scale, z * scale, (PAGE.w - 1) * scale, 0.5 * scale);
  }
  // Tear-off perforations.
  context.fillStyle = "rgba(40, 52, 48, 0.22)";
  for (const x of [0.5, PAGE.w - 0.5]) {
    for (let z = 0.02; z < PAGE.h; z += 0.06) context.fillRect(x * scale - 1, z * scale, 2, 0.032 * scale);
  }
  if (grain) {
    context.globalCompositeOperation = "multiply";
    context.globalAlpha = 0.2;
    const pattern = context.createPattern(grain, "repeat");
    context.fillStyle = pattern;
    context.fillRect(0, 0, element.width, element.height);
    context.globalAlpha = 1;
  }
  // Sprocket holes are cut through the alpha channel.
  context.globalCompositeOperation = "destination-out";
  for (const x of [0.25, PAGE.w - 0.25]) {
    for (let z = 0.25; z < PAGE.h; z += 0.5) {
      context.beginPath();
      context.arc(x * scale, z * scale, 0.078 * scale, 0, Math.PI * 2);
      context.fill();
    }
  }
  return element;
}

// High-resolution decal for the printed lines, so the text stays sharp
// when the camera approaches the selected row.
const PRINT = { x0: 0.6, x1: 8.2, z0: 0.62, z1: 2.52 };
function printTexture(width) {
  const scale = width / (PRINT.x1 - PRINT.x0);
  const element = canvas(width, Math.round((PRINT.z1 - PRINT.z0) * scale));
  const context = element.getContext("2d");
  const at = (x, z) => [(x - PRINT.x0) * scale, (z - PRINT.z0) * scale];
  const em = (CELL / 0.6) * scale;
  context.textBaseline = "alphabetic";
  context.fillStyle = INK;
  context.font = `600 ${em}px "JetBrains Mono", monospace`;
  context.fillText("whitespace-positive.txt", ...at(LEFT, HEADER_Z));
  context.globalAlpha = 0.62;
  context.font = `400 ${em * 0.78}px "JetBrains Mono", monospace`;
  context.fillText("243 B   sha256 2341d4ab…a946cc730", ...at(LEFT, HEADER_Z + LINE * 1.15));
  context.globalAlpha = 0.3;
  context.fillRect(...at(LEFT, HEADER_Z + LINE * 1.6), 7.2 * scale, Math.max(1, 0.006 * scale));
  context.globalAlpha = 0.94;
  context.font = `400 ${em}px "JetBrains Mono", monospace`;
  // Each character sits in its 10 cpi cell, as an impact printer would place it.
  [...SENTENCE].forEach((character, column) => {
    const [x, z] = at(LEFT + column * CELL, ROW_Z[0] + 0.035);
    context.fillText(character, x + (CELL * scale - context.measureText(character).width) / 2, z);
  });
  return element;
}

// Labels share one atlas: the decoder output is drawn cell by cell at the
// listing's 10 cpi, the selected bits at the same size.
const OUTPUT = `${DECODER}:`;
const ATLAS_CELL = 64;
function labelAtlas() {
  const element = canvas(4096, ATLAS_CELL * 8);
  const context = element.getContext("2d");
  const em = ATLAS_CELL / 0.6;
  context.textBaseline = "alphabetic";
  context.textAlign = "center";
  const slots = new Map();
  const cell = (key, character, column, row, colour, weight) => {
    const x = column * ATLAS_CELL;
    const y = row * ATLAS_CELL * 2;
    context.fillStyle = colour;
    context.font = `${weight} ${em}px "JetBrains Mono", monospace`;
    context.fillText(character, x + ATLAS_CELL / 2, y + ATLAS_CELL * 1.36);
    slots.set(key, [x, y, ATLAS_CELL, ATLAS_CELL * 2]);
  };
  [...OUTPUT].forEach((character, column) => cell(`out:${column}`, character, column, 0, DECODE_INK, 500));
  // The flag is printed in expanded mode: double width and height.
  context.font = `600 ${em * 2}px "JetBrains Mono", monospace`;
  context.fillStyle = DECODE_INK;
  DECODED.forEach((character, index) => {
    const x = index * ATLAS_CELL * 2;
    context.fillText(character, x + ATLAS_CELL, ATLAS_CELL * 4 + ATLAS_CELL * 2.72);
    slots.set(`char:${index}`, [x, ATLAS_CELL * 4, ATLAS_CELL * 2, ATLAS_CELL * 4]);
  });
  [...RUN.slice(0, 16)].forEach((symbol, index) =>
    cell(`bit:${index}`, symbol === "T" ? "1" : "0", 32 + index, 1, symbol === "T" ? "#2a6db6" : "#557570", 500));
  return { element, slots };
}

function arrowGeometry() {
  const shape = new Shape();
  const w = 0.009;
  const head = 0.026;
  shape.moveTo(-0.04, -w);
  shape.lineTo(0.012, -w);
  shape.lineTo(0.012, -head);
  shape.lineTo(0.043, 0);
  shape.lineTo(0.012, head);
  shape.lineTo(0.012, w);
  shape.lineTo(-0.04, w);
  shape.closePath();
  const geometry = new ExtrudeGeometry(shape, {
    depth: 0.014, bevelEnabled: true, bevelThickness: 0.003, bevelSize: 0.0025, bevelSegments: 2,
  });
  geometry.rotateX(-Math.PI / 2);
  return geometry;
}

function frameGeometry(width, depth, line) {
  const outer = new Shape();
  outer.moveTo(-width / 2, -depth / 2);
  outer.lineTo(width / 2, -depth / 2);
  outer.lineTo(width / 2, depth / 2);
  outer.lineTo(-width / 2, depth / 2);
  outer.closePath();
  const hole = new Shape();
  hole.moveTo(-width / 2 + line, -depth / 2 + line);
  hole.lineTo(-width / 2 + line, depth / 2 - line);
  hole.lineTo(width / 2 - line, depth / 2 - line);
  hole.lineTo(width / 2 - line, -depth / 2 + line);
  hole.closePath();
  outer.holes.push(hole);
  const geometry = new ExtrudeGeometry(outer, { depth: 0.0006, bevelEnabled: false });
  geometry.rotateX(-Math.PI / 2);
  return geometry;
}

function loadImage(url) {
  return new Promise((resolve) => {
    const image = new Image();
    image.decoding = "async";
    image.addEventListener("load", () => resolve(image));
    image.addEventListener("error", () => resolve(null));
    image.src = url;
  });
}

export async function createSpecimenScene(host, { assetBase, compact = false } = {}) {
  await Promise.all([
    document.fonts.load(`600 40px "JetBrains Mono"`),
    document.fonts.load(`400 40px "JetBrains Mono"`),
  ]).catch(() => {});
  const [grain, contact] = await Promise.all([
    loadImage(new URL("paper-grain.webp", assetBase).href),
    loadImage(new URL("contact-shadow.webp", assetBase).href),
  ]);

  const renderer = new WebGLRenderer({ antialias: true, alpha: false, powerPreference: "low-power" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, compact ? 2 : 1.75));
  renderer.outputColorSpace = SRGBColorSpace;
  renderer.toneMapping = NeutralToneMapping;
  renderer.toneMappingExposure = 1.0;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = PCFShadowMap;
  renderer.shadowMap.autoUpdate = true;
  renderer.setClearColor(new Color(PANEL));
  const element = renderer.domElement;
  element.className = "specimen-canvas";
  element.setAttribute("aria-hidden", "true");

  const anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
  const scene = new Scene();
  const camera = new PerspectiveCamera(28, 2, 0.05, 80);

  scene.add(new HemisphereLight("#e8f1ec", "#0a1416", 0.36));
  const key = new SpotLight("#fff4e4", 3.6, 0, 0.5, 1, 0);
  key.position.set(-1.0, 6.6, -0.9);
  key.target.position.set(4.2, 0, 2.2);
  key.castShadow = true;
  key.shadow.mapSize.set(compact ? 1024 : 2048, compact ? 1024 : 2048);
  key.shadow.camera.near = 2;
  key.shadow.camera.far = 20;
  key.shadow.bias = -0.0003;
  key.shadow.normalBias = 0.004;
  key.shadow.radius = 2.5;
  key.shadow.intensity = 0.86;
  scene.add(key, key.target);

  // Desk and baked contact shadow from the Blender authoring scene.
  const desk = new Mesh(new PlaneGeometry(60, 40), new MeshStandardMaterial({ color: COLORS.desk, emissive: PANEL, roughness: 0.92 }));
  desk.rotation.x = -Math.PI / 2;
  desk.position.set(PAGE.w / 2, -0.002, PAGE.h / 2);
  desk.receiveShadow = true;
  scene.add(desk);
  if (contact) {
    const texture = new Texture(contact);
    texture.colorSpace = NoColorSpace;
    texture.needsUpdate = true;
    const shadow = new Mesh(new PlaneGeometry(PAGE.w + 2, PAGE.h + 2), new MeshBasicMaterial({
      color: "#000000", alphaMap: texture, transparent: true, opacity: 0.85, depthWrite: false,
    }));
    shadow.rotation.x = -Math.PI / 2;
    shadow.position.set(PAGE.w / 2, -0.001, PAGE.h / 2);
    scene.add(shadow);
  }

  // Paper with sprocket holes and a gentle curl on the right edge.
  const paperCanvas = paperTexture(grain);
  const paperMap = new CanvasTexture(paperCanvas);
  paperMap.colorSpace = SRGBColorSpace;
  paperMap.anisotropy = anisotropy;
  const paperGeometry = new PlaneGeometry(PAGE.w, PAGE.h, 96, 8);
  paperGeometry.rotateX(-Math.PI / 2);
  paperGeometry.translate(PAGE.w / 2, 0, PAGE.h / 2);
  const position = paperGeometry.attributes.position;
  for (let index = 0; index < position.count; index += 1) position.setY(index, curl(position.getX(index)));
  paperGeometry.computeVertexNormals();
  const paperMaterial = new MeshStandardMaterial({ map: paperMap, roughness: 0.88, alphaTest: 0.5 });
  if (grain) {
    const bump = new Texture(grain);
    bump.wrapS = bump.wrapT = RepeatWrapping;
    bump.repeat.set(PAGE.w, PAGE.h);
    bump.needsUpdate = true;
    paperMaterial.bumpMap = bump;
    paperMaterial.bumpScale = 0.18;
  }
  const paper = new Mesh(paperGeometry, paperMaterial);
  paper.castShadow = true;
  paper.receiveShadow = true;
  scene.add(paper);

  const printCanvas = printTexture(compact ? 2048 : 4096);
  const printMap = new CanvasTexture(printCanvas);
  printMap.colorSpace = SRGBColorSpace;
  printMap.anisotropy = anisotropy;
  const print = new Mesh(new PlaneGeometry(PRINT.x1 - PRINT.x0, PRINT.z1 - PRINT.z0), new MeshStandardMaterial({
    map: printMap, transparent: true, roughness: 0.7, depthWrite: false,
    polygonOffset: true, polygonOffsetFactor: -2,
  }));
  print.rotation.x = -Math.PI / 2;
  print.position.set((PRINT.x0 + PRINT.x1) / 2, 0.0005, (PRINT.z0 + PRINT.z1) / 2);
  print.receiveShadow = true;
  scene.add(print);

  // Selection frame around the verified 16 characters.
  const bandWidth = SELECTED.x1 - SELECTED.x0 + 0.08;
  const band = new Group();
  const bandFrame = new Mesh(frameGeometry(bandWidth, 0.16, 0.007),
    new MeshBasicMaterial({ color: COLORS.band, transparent: true, depthWrite: false }));
  const bandFill = new Mesh(new PlaneGeometry(bandWidth, 0.16),
    new MeshBasicMaterial({ color: COLORS.band, transparent: true, depthWrite: false }));
  bandFill.rotation.x = -Math.PI / 2;
  band.add(bandFill, bandFrame);
  band.position.set((SELECTED.x0 + SELECTED.x1) / 2, 0.0012, SELECTED.z);
  scene.add(band);

  // Whitespace marks: a round dot for a space, an arrow for a tab.
  const dotGeometry = new CylinderGeometry(0.031, 0.033, 0.016, 32);
  dotGeometry.translate(0, 0.008, 0);
  const marks = {
    s: new InstancedMesh(dotGeometry, new MeshStandardMaterial({ color: COLORS.space, roughness: 0.34 }),
      cells.filter((cell) => cell.symbol === "s").length),
    T: new InstancedMesh(arrowGeometry(), new MeshStandardMaterial({ color: COLORS.tab, roughness: 0.3 }),
      cells.filter((cell) => cell.symbol === "T").length),
  };
  for (const mesh of Object.values(marks)) {
    mesh.castShadow = true;
    mesh.receiveShadow = true;
    scene.add(mesh);
  }
  const slots = { s: 0, T: 0 };
  for (const cell of cells) cell.slot = slots[cell.symbol]++;

  // Cell baselines show where each invisible character sits on the paper.
  const baseline = new InstancedMesh(new PlaneGeometry(0.078, 0.006),
    new MeshBasicMaterial({ color: "#3d5552", transparent: true, depthWrite: false }), cells.length);
  baseline.geometry.rotateX(-Math.PI / 2);
  scene.add(baseline);

  // Bit and decoder labels.
  const atlas = labelAtlas();
  const atlasTexture = new CanvasTexture(atlas.element);
  atlasTexture.colorSpace = SRGBColorSpace;
  atlasTexture.anisotropy = anisotropy;
  function label(slot, width) {
    const [sx, sy, sw, sh] = atlas.slots.get(slot);
    const height = width * (sh / sw);
    const geometry = new PlaneGeometry(width, height);
    const uv = geometry.attributes.uv;
    const W = atlas.element.width;
    const H = atlas.element.height;
    for (let index = 0; index < uv.count; index += 1) {
      uv.setXY(index, (sx + uv.getX(index) * sw) / W, 1 - (sy + (1 - uv.getY(index)) * sh) / H);
    }
    geometry.rotateX(-Math.PI / 2);
    const mesh = new Mesh(geometry, new MeshBasicMaterial({
      map: atlasTexture, transparent: true, depthWrite: false, opacity: 0,
    }));
    scene.add(mesh);
    return mesh;
  }
  // Each bit is printed in the cell of the character it came from, under
  // the raised mark; the byte's character sits below its eight cells.
  const bitLabels = cells.slice(0, 16).map((cell) => {
    const mesh = label(`bit:${cell.index}`, CELL * 0.8);
    mesh.position.set(cell.x, 0.0015, cell.z - 0.012);
    return mesh;
  });
  const byteLabels = [0, 1].map((byte) => {
    const mesh = label(`char:${byte}`, CELL * 0.9);
    mesh.position.set((cells[byte * 8].x + cells[byte * 8 + 7].x) / 2, 0.0015, ROW_Z[0] + LINE * 0.95);
    return mesh;
  });
  const byteRules = [0, 1].map((byte) => {
    const rule = new Mesh(new PlaneGeometry(CELL * 7.6, 0.006),
      new MeshBasicMaterial({ color: DECODE_INK, transparent: true, depthWrite: false, opacity: 0 }));
    rule.geometry.rotateX(-Math.PI / 2);
    rule.position.set((cells[byte * 8].x + cells[byte * 8 + 7].x) / 2, 0.0015, ROW_Z[0] + LINE * 0.34);
    scene.add(rule);
    return rule;
  });
  const outputLabels = [...OUTPUT].map((_, column) => {
    const mesh = label(`out:${column}`, CELL);
    mesh.position.set(LEFT + (column + 0.5) * CELL, 0.0015, OUTPUT_Z - 0.02);
    return mesh;
  });
  const charLabels = DECODED.map((_, index) => {
    const mesh = label(`char:${index}`, CELL * 2);
    mesh.position.set(LEFT + (index + 0.5) * CELL * 2, 0.0015, FLAG_Z - 0.04);
    return mesh;
  });

  const state = {
    shot: 0, band: 0, lift: 0, bits: 0, wave: 0, decode: 0, yaw: 0, tilt: 0,
  };
  const helper = new Object3D();
  const target = new Vector3();
  let width = 0;
  let height = 0;
  let frameRequested = false;
  let disposed = false;
  let onFrame = null;

  function frameAt(shot) {
    const shots = shotsFor(width / height);
    const index = Math.min(shots.length - 2, Math.floor(shot));
    const t = ease(clamp01(shot - index));
    const a = shots[index];
    const b = shots[index + 1];
    const mix = (p, q) => p + (q - p) * t;
    return {
      target: a.target.map((value, axis) => mix(value, b.target[axis])),
      fit: [Math.exp(mix(Math.log(a.fit[0]), Math.log(b.fit[0]))), Math.exp(mix(Math.log(a.fit[1]), Math.log(b.fit[1])))],
      az: mix(a.az, b.az),
      el: mix(a.el, b.el),
    };
  }

  function placeCamera() {
    const frame = frameAt(state.shot);
    const aspect = width / height;
    const vertical = MathUtils.degToRad(camera.fov);
    const horizontal = 2 * Math.atan(Math.tan(vertical / 2) * aspect);
    const el = MathUtils.clamp(frame.el + state.tilt, 0.32, 1.32);
    const az = frame.az + state.yaw;
    // Fit the frame's width, and its depth as foreshortened by the elevation.
    const distance = Math.max(
      frame.fit[0] / 2 / Math.tan(horizontal / 2),
      (frame.fit[1] * Math.sin(el)) / 2 / Math.tan(vertical / 2),
    ) * 1.06;
    target.set(...frame.target);
    camera.position.set(
      target.x + distance * Math.sin(az) * Math.cos(el),
      target.y + distance * Math.sin(el),
      target.z + distance * Math.cos(az) * Math.cos(el),
    );
    camera.lookAt(target);
  }

  function placeMarks() {
    const wave = state.wave * (cells.length + 40);
    for (const cell of cells) {
      let rise;
      let height;
      if (cell.selected) {
        rise = ease(clamp01(state.lift * 1.5 - cell.index * (0.5 / 16)));
        height = 0.15 - 0.09 * clamp01(state.wave * 2);
      } else {
        rise = ease(clamp01((wave - (cell.index - 16)) / 40));
        height = 0.038;
      }
      const active = state.decode > cell.byte && state.decode < cell.byte + 1.6 ? 1 - Math.abs(state.decode - cell.byte - 0.6) : 0;
      const y = curl(cell.x) + rise * height + Math.max(0, active) * 0.035;
      const size = cell.selected ? 1.25 - 0.25 * clamp01(state.wave * 2) : 1;
      const scale = rise < 0.001 ? 0.0001 : size * (0.35 + 0.65 * ease(clamp01(rise * 2.2)));
      helper.position.set(cell.x, y, cell.z);
      helper.rotation.set(0, 0, 0);
      helper.scale.setScalar(scale);
      helper.updateMatrix();
      marks[cell.symbol].setMatrixAt(cell.slot, helper.matrix);
      helper.position.set(cell.x, curl(cell.x) + 0.0014, cell.z + 0.052);
      helper.scale.setScalar(rise < 0.001 || (cell.selected && state.bits > 0.01) ? 0.0001 : 1);
      helper.updateMatrix();
      baseline.setMatrixAt(cell.index, helper.matrix);
    }
    marks.s.instanceMatrix.needsUpdate = true;
    marks.T.instanceMatrix.needsUpdate = true;
    baseline.instanceMatrix.needsUpdate = true;
    baseline.material.opacity = 0.55 * Math.max(clamp01(state.lift * 2), clamp01(state.wave * 3));
  }

  function placeLabels() {
    band.visible = state.band > 0.001;
    bandFill.material.opacity = 0.1 * state.band;
    bandFrame.material.opacity = 0.95 * state.band;
    const fade = clamp01(1 - state.wave * 2.5);
    bitLabels.forEach((mesh, index) => {
      mesh.material.opacity = clamp01(state.bits * 1.6 - index * (0.6 / 16)) * fade;
    });
    byteLabels.forEach((mesh, byte) => {
      const shown = clamp01(state.bits * 2.2 - 1 - byte * 0.2) * fade;
      mesh.material.opacity = shown;
      byteRules[byte].material.opacity = shown * 0.7;
    });
    outputLabels.forEach((mesh, index) => {
      mesh.material.opacity = clamp01(state.decode * 3 - index * (1.2 / OUTPUT.length));
    });
    charLabels.forEach((mesh, index) => {
      mesh.material.opacity = clamp01(state.decode - index);
    });
  }

  function render() {
    frameRequested = false;
    if (disposed || !width) return;
    placeCamera();
    placeMarks();
    placeLabels();
    renderer.render(scene, camera);
    onFrame?.();
  }

  function invalidate() {
    if (frameRequested || disposed) return;
    frameRequested = true;
    requestAnimationFrame(render);
  }

  function resize() {
    const rect = host.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width));
    height = Math.max(1, Math.round(rect.height));
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    invalidate();
  }

  const observer = new ResizeObserver(resize);
  observer.observe(host);
  host.append(element);
  resize();

  element.addEventListener("webglcontextlost", (event) => {
    event.preventDefault();
    host.dispatchEvent(new CustomEvent("specimen-context-lost"));
  });

  return {
    element,
    state,
    invalidate,
    renderNow: render,
    set onFrame(callback) { onFrame = callback; },
    get info() { return renderer.info; },
    dispose() {
      disposed = true;
      observer.disconnect();
      renderer.dispose();
      element.remove();
    },
  };
}
