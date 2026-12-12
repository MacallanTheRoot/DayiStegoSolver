// Realtime specimen for whitespace-positive.txt, delivered in an envelope.
// Loaded on demand by specimen.js. The scene is a pure function of `state`,
// so any sequence can restart at any point.
import {
  WebGLRenderer, Scene, PerspectiveCamera, Group, Mesh, InstancedMesh, Object3D,
  BufferGeometry, BufferAttribute, PlaneGeometry, CylinderGeometry, ExtrudeGeometry, Shape,
  MeshStandardMaterial, MeshBasicMaterial, ShadowMaterial, CanvasTexture, Texture,
  HemisphereLight, SpotLight, DirectionalLight, PointLight, Vector2, Vector3, Raycaster, MathUtils,
  LineSegments, LineBasicMaterial, AdditiveBlending, Color,
  SRGBColorSpace, NoColorSpace, PCFShadowMap, NeutralToneMapping, RepeatWrapping,
  FrontSide, BackSide, DoubleSide,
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

// The envelope (authoring/envelope_build.py) lies with its mouth towards the
// viewer. Inside, the sheet rests on the floor panel with its top edge
// furthest away; it leaves through the mouth bottom edge first, so it reads
// the right way up once it is out.
const ENVELOPE = { w: 15.5, h: 11.9, floor: 0.002, top: 0.030, crease: 0.0503 };
const MOUTH_Z = -0.3;
const SHEET_Y = 0.012;
const INSIDE_Z = MOUTH_Z - 11.55;
const CENTRE = { x: PAGE.w / 2, z: MOUTH_Z - ENVELOPE.h / 2 };
// Opening pushes the sheet out until this much of the slide shows its edge.
const EDGE = 0.13;
// Thickness used to rest the turned envelope on the desk.
const THICK = 0.036;
// Seal across the flap tip, in envelope coordinates (mouth at z = 0).
const SEAL = { r: 0.42, z: -(4.65 - ENVELOPE.crease) };

const cells = [...RUN].map((symbol, index) => {
  const column = SENTENCE.length + index;
  const row = Math.floor(column / COLUMNS);
  const x = LEFT + ((column % COLUMNS) + 0.5) * CELL;
  return { symbol, index, byte: Math.floor(index / 8), x, z: ROW_Z[row], selected: index < 16 };
});
const SELECTED = { x0: cells[0].x - CELL / 2, x1: cells[15].x + CELL / 2, z: ROW_Z[0] };
// Dayı's pencil stroke where the visible sentence ends (column 34): the
// same stroke as in the night-desk still (authoring/night_watch.py).
// Inspection starts to its right.
const PENCIL = { x: SELECTED.x0 + 0.02, top: ROW_Z[0] - 0.78, bottom: ROW_Z[0] + 0.46 };

const INK = "#1d2a2b";
const DECODE_INK = "#9a4b12";
const COLORS = {
  paper: "#f5f1e6", space: "#8db4ad", tab: "#3d8fe6", band: "#1fae7e",
  envelope: "#d9c59e", lining: "#cdb58a", inside: "#7d6c52", seal: "#123336",
};

// Camera shots: the envelope within reach, the sheet drawn out of it, the
// sheet at rest, the selected row, and the decoder output. Each frames a
// region of the desk by width and depth; `light` places the key light over
// the subject (target x, y, z, distance scale, cone angle) and sets a
// shadowless fill from the viewer's side that keeps the open flap readable.
// The envelope is seen a little from the right, so the mouth stays in view
// past the lifted flap.
export const FRAMES = {
  envelope: { target: [CENTRE.x, 0, -4.1], fit: [21, 19.6], az: -0.14, el: 0.98, fov: 32, light: [CENTRE.x - 1, 0, -4, 1.75, 0.66, 0.42] },
  pull: { target: [CENTRE.x, 0, 1.6], fit: [22, 25.8], az: -0.12, el: 1.08, fov: 32, light: [CENTRE.x - 0.5, 0, 0.5, 1.75, 0.66, 0.36] },
  ready: { target: [4.7, 0, 1.15], fit: [8.6, 5.4], az: -0.2, el: 0.96, fov: 30, light: [5.2, 0, 1.2, 1.3, 0.56, 0.3] },
  row: { target: [SELECTED.x0 + 0.72, 0, SELECTED.z + 0.03], fit: [2.3, 0.9], az: -0.24, el: 0.8, fov: 28, light: [4.2, 0, 2.2, 1, 0.5, 0] },
  resolve: { target: [3.3, 0, 2.55], fit: [6.0, 2.3], az: -0.14, el: 1.02, fov: 28, light: [4.2, 0, 2.2, 1, 0.5, 0] },
};
const SHOTS = [null, FRAMES.ready, FRAMES.row, FRAMES.resolve];

// Denetim Kulübesi (authoring/kulube_build.py): the booth around the
// envelope, seen from the pavement under the rain. `height` fits the view
// vertically for this near-level shot. `view` mixes from it to the shots
// above as the sheet comes out.
const BOOTH = {
  // Standing at the counter, the eye a little above it and level with the
  // booth, close enough to reach the envelope: fitted to the approved calm
  // frame (sign above Dayı's head, aviators near a third of the height, the
  // envelope and counter lip in the lower fifth).
  // The lamp's pool falls on the near half of the envelope, over the stamp.
  wide: { pos: [CENTRE.x, 10, 38], target: [CENTRE.x, 11.8, -30], fov: 46, light: [CENTRE.x - 3, 0, -6.5, 2.1, 0.95, 0.18] },
  // Portrait: the envelope and the tea side by side, Dayı above them.
  compact: { pos: [CENTRE.x + 4, 16, 48], target: [CENTRE.x + 4, 21, -20], fov: 62, light: [CENTRE.x - 4, 0, -10, 2.1, 0.95, 0.18] },
};
// Where the envelope waits on the counter, before it slides to the visitor.
const APPROACH = 2.6;
// It is pushed across at a slight angle and straightens as it arrives.
const APPROACH_YAW = -0.17;
// At rest it leans back a little towards Dayı's folded forearms, front edge down.
const APPROACH_PROP = 0.2;
// Opened on the counter, the envelope is then carried to the visitor: held
// up at this tilt (radians from flat), filling this share of the view's width.
const HOLD_TILT = 0.62;
const HOLD_FILL = { wide: 0.62, compact: 0.92 };
// In the booth the envelope lies the other way round: the flap is hinged on
// Dayı's side, so it lifts away from the visitor and the sheet comes out of
// the far edge, top first, still reading the right way up.
// Open, the flap stands well up from the far edge, so its triangle and its
// crease read from the visitor's eye.
const BOOTH_FLAP_OPEN = 0.6;
// The warm light on the carried envelope, from the lamp's side: left, above
// and a little towards the visitor.
const HELD_LIGHT = new Vector3(-15, 16, -5);
// The booth's flap narrows to a point: its width at the tip, as a share of
// the authored flap's (the stamp is drawn wider to match).
const BOOTH_FLAP_TAPER = 0.62;
const flapNarrowing = (s) => 1 - BOOTH_FLAP_TAPER * MathUtils.clamp(s / FLAP_UV.h, 0, 1);
const COLOR_LAMP = new Color("#ffb46a");
// The desk lamp's bulb and the middle of Dayı's moustache (authoring/kulube_build.py).
const LAMP_BULB = new Vector3(CENTRE.x - 15.7, 16.5, -9.6);
const DAYI_FACE = new Vector3(CENTRE.x, 19.5, -23.8);
const COLOR_KEY = new Color("#fff4e4");
const LIGHT_OFFSET = [-5.2, 6.6, -3.1];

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
  // Graphite: a soft-pressed stroke, a little uneven, as in the still.
  context.globalAlpha = 0.82;
  context.strokeStyle = "#45474d";
  context.lineCap = "round";
  context.lineWidth = 0.075 * scale;
  context.beginPath();
  for (let step = 0; step <= 12; step += 1) {
    const t = step / 12;
    const [x, z] = at(PENCIL.x + 0.012 * Math.sin(t * 5.1) + 0.006 * t, PENCIL.top + (PENCIL.bottom - PENCIL.top) * t);
    if (step === 0) context.moveTo(x, z);
    else context.lineTo(x, z);
  }
  context.stroke();
  context.globalAlpha = 1;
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

// Minimal reader for the authored GLB: one primitive per node, float
// positions, normals and UVs, integer indices. No materials or transforms.
async function loadMeshes(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`envelope unavailable: ${response.status}`);
  const buffer = await response.arrayBuffer();
  const view = new DataView(buffer);
  if (view.getUint32(0, true) !== 0x46546c67) throw new Error("envelope is not a GLB file");
  const jsonLength = view.getUint32(12, true);
  const json = JSON.parse(new TextDecoder().decode(new Uint8Array(buffer, 20, jsonLength)));
  const binary = 20 + jsonLength + 8;
  const read = (index) => {
    const accessor = json.accessors[index];
    const bufferView = json.bufferViews[accessor.bufferView];
    const size = { SCALAR: 1, VEC2: 2, VEC3: 3 }[accessor.type];
    const Type = { 5126: Float32Array, 5123: Uint16Array, 5125: Uint32Array }[accessor.componentType];
    const offset = binary + (bufferView.byteOffset ?? 0) + (accessor.byteOffset ?? 0);
    return new BufferAttribute(new Type(buffer, offset, accessor.count * size), size);
  };
  const meshes = {};
  for (const node of json.nodes) {
    if (node.mesh === undefined) continue;
    const primitive = json.meshes[node.mesh].primitives[0];
    const geometry = new BufferGeometry();
    geometry.setAttribute("position", read(primitive.attributes.POSITION));
    geometry.setAttribute("normal", read(primitive.attributes.NORMAL));
    geometry.setAttribute("uv", read(primitive.attributes.TEXCOORD_0));
    geometry.setIndex(read(primitive.indices));
    meshes[node.name] = geometry;
  }
  return meshes;
}

// The Dayı mark on a round seal, drawn into a canvas context at (x, y).
const MARK = new Path2D("M17 23v-6h6m-6 24v6h6M28 17h6a15 15 0 0 1 0 30h-6");
function drawSeal(context, x, y, radius, mirrored = false) {
  context.save();
  context.translate(x, y);
  if (mirrored) context.scale(1, -1);
  context.fillStyle = COLORS.seal;
  context.beginPath();
  context.arc(0, 0, radius, 0, Math.PI * 2);
  context.fill();
  context.strokeStyle = "rgba(115, 231, 186, 0.55)";
  context.lineWidth = radius * 0.04;
  context.beginPath();
  context.arc(0, 0, radius * 0.86, 0, Math.PI * 2);
  context.stroke();
  const scale = (radius * 1.1) / 64;
  context.scale(scale, scale);
  context.translate(-32, -32);
  context.strokeStyle = "#73e7ba";
  context.lineWidth = 4;
  context.lineCap = "round";
  context.lineJoin = "round";
  context.stroke(MARK);
  context.fillStyle = "#ffcf79";
  context.fillRect(28, 28, 8, 8);
  context.restore();
}

// Flap faces: the outside carries the seal's lower half; the inside shows a
// gum strip along the tip. Canvas y runs from the crease (0) to the tip, so
// the outside, seen folded over, shows the canvas mirrored top to bottom.
const FLAP_UV = { w: ENVELOPE.w, h: 4.65 };
function flapTexture(fibres, inside, stamped = false) {
  const scale = 132;
  const element = canvas(Math.round(FLAP_UV.w * scale), Math.round(FLAP_UV.h * scale));
  const context = element.getContext("2d");
  context.fillStyle = inside ? COLORS.lining : COLORS.envelope;
  context.fillRect(0, 0, element.width, element.height);
  if (fibres) {
    context.save();
    context.globalCompositeOperation = "multiply";
    context.scale(0.8, 0.8);
    context.fillStyle = context.createPattern(fibres, "repeat");
    context.fillRect(0, 0, element.width / 0.8, element.height / 0.8);
    context.restore();
  }
  const middle = element.width / 2;
  const tip = element.height;
  if (stamped) {
    // The crease: a dark fold line with the paper's turn lit just beyond it.
    context.fillStyle = inside ? "rgba(60, 38, 14, 0.55)" : "rgba(70, 48, 22, 0.4)";
    context.fillRect(0, 0, element.width, 0.05 * scale);
    context.fillStyle = "rgba(255, 240, 210, 0.3)";
    context.fillRect(0, 0.05 * scale, element.width, 0.035 * scale);
  }
  if (inside) {
    context.fillStyle = "rgba(160, 120, 50, 0.28)";
    context.beginPath();
    context.ellipse(middle, tip, 4.2 * scale, 0.55 * scale, 0, Math.PI, Math.PI * 2);
    context.fill();
  } else if (stamped) {
    // The booth's stamp is on the body, below the clasp.
  } else {
    drawSeal(context, middle, tip, SEAL.r * scale, true);
  }
  return element;
}

function signTexture() {
  const element = canvas(1024, 180);
  const context = element.getContext("2d");
  context.fillStyle = "#d8cfb8";
  context.fillRect(0, 0, 1024, 180);
  context.strokeStyle = "#5c4a33";
  context.lineWidth = 10;
  context.strokeRect(10, 10, 1004, 160);
  context.fillStyle = "#1d1a16";
  context.font = `700 104px "Instrument Sans", sans-serif`;
  context.textAlign = "center";
  context.textBaseline = "middle";
  context.fillText("DENETİM KULÜBESİ", 512, 96);
  return element;
}

function tileTexture() {
  const element = canvas(256, 256);
  const context = element.getContext("2d");
  context.fillStyle = "#e9e6dc";
  context.fillRect(0, 0, 256, 256);
  context.strokeStyle = "#1d4f8f";
  context.lineWidth = 10;
  context.strokeRect(14, 14, 228, 228);
  context.fillStyle = "#1d4f8f";
  context.beginPath();
  context.ellipse(128, 120, 34, 62, 0, 0, Math.PI * 2);
  context.fill();
  context.fillStyle = "#b3262b";
  context.beginPath();
  context.ellipse(128, 104, 16, 30, 0, 0, Math.PI * 2);
  context.fill();
  return element;
}

function saucerTexture() {
  const element = canvas(256, 32);
  const context = element.getContext("2d");
  for (let i = 0; i < 16; i += 1) {
    context.fillStyle = i % 2 ? "#f1ece4" : "#b3262b";
    context.fillRect(i * 16, 0, 16, 32);
  }
  return element;
}

// Soft puff for the steam over the tea.
function puffTexture() {
  const element = canvas(64, 64);
  const context = element.getContext("2d");
  const gradient = context.createRadialGradient(32, 32, 0, 32, 32, 32);
  gradient.addColorStop(0, "rgba(255,255,255,0.55)");
  gradient.addColorStop(1, "rgba(255,255,255,0)");
  context.fillStyle = gradient;
  context.fillRect(0, 0, 64, 64);
  return element;
}

// One forked bolt, far away over the water.
function boltTexture() {
  const element = canvas(256, 512);
  const context = element.getContext("2d");
  const path = [[150, 0], [128, 120], [150, 150], [104, 290], [128, 310], [70, 512]];
  for (const [width, alpha] of [[18, 0.12], [7, 0.4], [2.4, 1]]) {
    context.strokeStyle = `rgba(214, 222, 255, ${alpha})`;
    context.lineWidth = width;
    context.lineJoin = "round";
    context.beginPath();
    path.forEach(([x, y], index) => (index ? context.lineTo(x, y) : context.moveTo(x, y)));
    context.stroke();
    context.beginPath();
    context.moveTo(104, 290);
    context.lineTo(60, 360);
    context.lineTo(70, 420);
    context.stroke();
  }
  return element;
}

// The envelope's front: plain manila with the Dayı mark printed small in a
// corner and a ruled block for the addressee. Canvas top is the far edge.
// The booth's envelope top, seen close: kraft with its fibres, a light rim
// where the paper's edge turns, a softly creased corner at each end of the
// near edge, a dark lip at the open mouth, and the "DOSYA 001" stamp near
// the visitor. Canvas x runs left to right as the visitor sees it, y from
// the mouth (top) to the near edge. Returns the colour map and a matching
// height map for the bump.
function kraftTextures(fibres) {
  const scale = 132;
  const W = Math.round(ENVELOPE.w * scale);
  const H = Math.round(ENVELOPE.h * scale);
  const colour = canvas(W, H);
  const height = canvas(W, H);
  const c = colour.getContext("2d");
  const h = height.getContext("2d");
  c.fillStyle = COLORS.envelope;
  c.fillRect(0, 0, W, H);
  h.fillStyle = "#808080";
  h.fillRect(0, 0, W, H);
  if (fibres) {
    c.save();
    c.globalCompositeOperation = "multiply";
    c.scale(0.7, 0.7);
    c.fillStyle = c.createPattern(fibres, "repeat");
    c.fillRect(0, 0, W / 0.7, H / 0.7);
    c.restore();
  }
  // Fibres: short strokes, lighter and darker than the kraft, mostly along
  // the paper's machine direction; the same strokes raise the bump.
  let seed = 7;
  const random = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  for (let i = 0; i < 9000; i += 1) {
    const x = random() * W;
    const y = random() * H;
    const length = (0.06 + random() * 0.22) * scale;
    const angle = (random() - 0.5) * 0.9;
    const dark = random() < 0.55;
    c.strokeStyle = dark ? `rgba(92, 64, 30, ${0.06 + random() * 0.12})` : `rgba(255, 238, 200, ${0.05 + random() * 0.1})`;
    c.lineWidth = 0.6 + random() * 1.4;
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(x + Math.cos(angle) * length, y + Math.sin(angle) * length);
    c.stroke();
    h.strokeStyle = dark ? "rgba(40, 40, 40, 0.18)" : "rgba(220, 220, 220, 0.16)";
    h.lineWidth = c.lineWidth;
    h.beginPath();
    h.moveTo(x, y);
    h.lineTo(x + Math.cos(angle) * length, y + Math.sin(angle) * length);
    h.stroke();
  }
  // A gentle unevenness over the sheet.
  for (let i = 0; i < 26; i += 1) {
    const x = random() * W;
    const y = random() * H;
    const r = (1 + random() * 2.5) * scale;
    const glow = c.createRadialGradient(x, y, 0, x, y, r);
    glow.addColorStop(0, random() < 0.5 ? "rgba(120, 84, 40, 0.07)" : "rgba(255, 236, 196, 0.06)");
    glow.addColorStop(1, "rgba(0, 0, 0, 0)");
    c.fillStyle = glow;
    c.fillRect(x - r, y - r, r * 2, r * 2);
  }
  // The edge: a light turn of the paper, a soft dark line just inside it.
  const rim = 0.06 * scale;
  c.strokeStyle = "rgba(255, 240, 210, 0.55)";
  c.lineWidth = rim;
  c.strokeRect(rim / 2, rim / 2, W - rim, H - rim);
  c.strokeStyle = "rgba(70, 48, 22, 0.35)";
  c.lineWidth = 0.03 * scale;
  c.strokeRect(rim * 1.6, rim * 1.6, W - rim * 3.2, H - rim * 3.2);
  h.strokeStyle = "rgba(255, 255, 255, 0.6)";
  h.lineWidth = rim;
  h.strokeRect(rim / 2, rim / 2, W - rim, H - rim);
  // Creased corners at the near edge: a fold line across each corner, the
  // tip a shade lighter, a darker crease beside it.
  for (const side of [0, 1]) {
    const x0 = side ? W : 0;
    const dir = side ? -1 : 1;
    const a = (0.9 + 0.2 * side) * scale;
    c.fillStyle = "rgba(255, 236, 200, 0.18)";
    c.beginPath();
    c.moveTo(x0, H - a);
    c.lineTo(x0 + dir * a * 0.95, H);
    c.lineTo(x0, H);
    c.fill();
    for (const [offset, tone, width] of [[0, "rgba(64, 42, 18, 0.45)", 0.035], [0.05, "rgba(255, 240, 210, 0.35)", 0.025]]) {
      c.strokeStyle = tone;
      c.lineWidth = width * scale;
      c.beginPath();
      c.moveTo(x0, H - a - offset * scale);
      c.quadraticCurveTo(x0 + dir * a * 0.42, H - a * 0.46, x0 + dir * (a * 0.95 + offset * scale), H);
      c.stroke();
    }
    h.strokeStyle = "rgba(30, 30, 30, 0.7)";
    h.lineWidth = 0.05 * scale;
    h.beginPath();
    h.moveTo(x0, H - a);
    h.quadraticCurveTo(x0 + dir * a * 0.42, H - a * 0.46, x0 + dir * a * 0.95, H);
    h.stroke();
  }
  // The open mouth's lip, a dark band along the top edge.
  const lip = c.createLinearGradient(0, 0, 0, 0.5 * scale);
  lip.addColorStop(0, "rgba(40, 24, 8, 0.75)");
  lip.addColorStop(1, "rgba(40, 24, 8, 0)");
  c.fillStyle = lip;
  c.fillRect(0, 0, W, 0.5 * scale);
  // "DOSYA 001", stamped large on the near half, below the clasp.
  c.save();
  c.translate(W / 2, H - 3.0 * scale);
  c.rotate(-0.045);
  // A deep red, so it stays apart from the kraft under the lamp's orange.
  c.globalAlpha = 0.94;
  c.strokeStyle = "#7f120e";
  c.fillStyle = "#7f120e";
  c.scale(1.18, 1.3);
  c.lineWidth = 0.2 * scale;
  c.strokeRect(-3.5 * scale, -0.85 * scale, 7.0 * scale, 1.7 * scale);
  c.lineWidth = 0.06 * scale;
  c.strokeRect(-3.28 * scale, -0.64 * scale, 6.56 * scale, 1.28 * scale);
  c.font = `800 ${1.16 * scale}px "JetBrains Mono", monospace`;
  c.textAlign = "center";
  c.textBaseline = "middle";
  c.fillText("DOSYA 001", 0, 0.06 * scale);
  // Worn ink: a few gaps in the stamp.
  c.globalCompositeOperation = "destination-out";
  for (let i = 0; i < 160; i += 1) {
    c.globalAlpha = 0.25 + random() * 0.5;
    c.fillRect((random() - 0.5) * 7.2 * scale, (random() - 0.5) * 1.8 * scale, (0.02 + random() * 0.08) * scale, (0.02 + random() * 0.05) * scale);
  }
  c.restore();
  return { colour, height };
}

function frontTexture(fibres) {
  const scale = 96;
  const element = canvas(Math.round(ENVELOPE.w * scale), Math.round(ENVELOPE.h * scale));
  const context = element.getContext("2d");
  context.fillStyle = COLORS.envelope;
  context.fillRect(0, 0, element.width, element.height);
  if (fibres) {
    context.save();
    context.globalCompositeOperation = "multiply";
    context.scale(0.58, 0.58);
    context.fillStyle = context.createPattern(fibres, "repeat");
    context.fillRect(0, 0, element.width / 0.58, element.height / 0.58);
    context.restore();
  }
  context.globalAlpha = 0.86;
  drawSeal(context, 1.5 * scale, 1.5 * scale, 0.55 * scale);
  context.globalAlpha = 1;
  context.fillStyle = "rgba(70, 54, 30, 0.28)";
  for (let line = 0; line < 3; line += 1) {
    context.fillRect(7.6 * scale, (6.4 + line * 0.75) * scale, 5.6 * scale, 0.025 * scale);
  }
  return element;
}

function sealHalfTexture() {
  const size = 256;
  const element = canvas(size, size / 2);
  drawSeal(element.getContext("2d"), size / 2, size / 2, size / 2);
  return element;
}

// Height of the envelope's top panel (authoring/envelope_build.py).
const smooth = (t) => ease(clamp01(t));
const panelHeight = (x, z) => 0.004 + 0.026 * smooth((ENVELOPE.w / 2 - Math.abs(x)) / 0.32) * smooth((z + ENVELOPE.h) / 0.32);

// Closed position of a flap point stored open at (x, s).
const closedFlap = (x, s) => [x, ENVELOPE.floor + (2 * ENVELOPE.crease) / Math.PI, -(s - ENVELOPE.crease)];

// A ribbon along the sealed flap's outline (sides and tip), fading outwards.
function flapEdgeGeometry(rest, row) {
  const rows = rest.length / 3 / row;
  const loop = [];
  for (let j = 0; j < rows; j += 1) loop.push(j * row);
  for (let i = 1; i < row; i += 1) loop.push((rows - 1) * row + i);
  for (let j = rows - 2; j >= 0; j -= 1) loop.push(j * row + row - 1);
  const points = loop.map((index) => closedFlap(rest[index * 3], rest[index * 3 + 2]));
  const positions = [];
  const uvs = [];
  const indices = [];
  points.forEach((point, index) => {
    const previous = points[Math.max(0, index - 1)];
    const next = points[Math.min(points.length - 1, index + 1)];
    const dx = next[0] - previous[0];
    const dz = next[2] - previous[2];
    const length = Math.hypot(dx, dz) || 1;
    // The loop runs anticlockwise seen from above, so outwards is (dz, -dx).
    const nx = dz / length;
    const nz = -dx / length;
    for (const [reach, v] of [[0, 0], [0.1, 1]]) {
      const x = point[0] + nx * reach;
      const z = point[2] + nz * reach;
      positions.push(x, panelHeight(x, z) + 0.0004, z);
      uvs.push(0.5, 1 - v);
    }
    if (index > 0) {
      const a = (index - 1) * 2;
      indices.push(a, a + 2, a + 1, a + 1, a + 2, a + 3);
    }
  });
  const geometry = new BufferGeometry();
  geometry.setAttribute("position", new BufferAttribute(new Float32Array(positions), 3));
  geometry.setAttribute("uv", new BufferAttribute(new Float32Array(uvs), 2));
  geometry.setIndex(indices);
  return geometry;
}

function fadeStrip() {
  const element = canvas(4, 64);
  const context = element.getContext("2d");
  const gradient = context.createLinearGradient(0, 0, 0, 64);
  gradient.addColorStop(0, "#fff");
  gradient.addColorStop(0.35, "#777");
  gradient.addColorStop(1, "#000");
  context.fillStyle = gradient;
  context.fillRect(0, 0, 4, 64);
  return element;
}

export async function createSpecimenScene(host, { assetBase, compact = false, booth = false } = {}) {
  await Promise.all([
    document.fonts.load(`600 40px "JetBrains Mono"`),
    document.fonts.load(`400 40px "JetBrains Mono"`),
  ]).catch(() => {});
  const [grain, contact, fibres, authored] = await Promise.all([
    loadImage(new URL("paper-grain.webp", assetBase).href),
    loadImage(new URL("contact-shadow.webp", assetBase).href),
    loadImage(new URL("envelope-fibres.webp", assetBase).href),
    loadMeshes(new URL("envelope.glb", assetBase).href),
  ]);
  const [kulube, backdropImage] = booth ? await Promise.all([
    loadMeshes(new URL("kulube.glb", assetBase).href),
    loadImage(new URL("kulube-backdrop.webp", assetBase).href),
    document.fonts.load(`700 40px "Instrument Sans"`).catch(() => {}),
  ]) : [null, null];

  // The canvas is transparent: the desk only darkens the page with shadows,
  // so the scene sits on the page background itself.
  const renderer = new WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
  renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, compact ? 2 : 1.75));
  renderer.outputColorSpace = SRGBColorSpace;
  renderer.toneMapping = NeutralToneMapping;
  renderer.toneMappingExposure = 1.0;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = PCFShadowMap;
  renderer.shadowMap.autoUpdate = true;
  renderer.setClearColor(0x000000, 0);
  const element = renderer.domElement;
  element.className = "specimen-canvas";
  element.setAttribute("aria-hidden", "true");

  const anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
  const scene = new Scene();
  // The near plane stays well away: the print inside the envelope lies only
  // 0.018 in under the panel, and depth precision has to separate them.
  const camera = new PerspectiveCamera(28, 4 / 3, 0.8, booth ? 900 : 120);
  const disposable = [];
  const own = (resource) => {
    disposable.push(resource);
    return resource;
  };

  const hemisphere = new HemisphereLight("#e8f1ec", "#0a1416", 0.36);
  scene.add(hemisphere);
  const key = new SpotLight("#fff4e4", 3.6, 0, 0.5, 1, 0);
  key.castShadow = true;
  key.shadow.mapSize.set(compact ? 1024 : 2048, compact ? 1024 : 2048);
  key.shadow.camera.near = 2;
  key.shadow.camera.far = 40;
  key.shadow.bias = -0.0003;
  key.shadow.normalBias = 0.004;
  key.shadow.radius = 2.5;
  key.shadow.intensity = 0.86;
  scene.add(key, key.target);
  const fill = new DirectionalLight("#f3efe6", 0);
  scene.add(fill, fill.target);

  const desk = new Mesh(own(new PlaneGeometry(90, 90)), own(new ShadowMaterial({ opacity: 0.5, depthWrite: false })));
  desk.rotation.x = -Math.PI / 2;
  desk.position.set(CENTRE.x, -0.002, CENTRE.z);
  desk.receiveShadow = true;
  scene.add(desk);
  const contactMap = contact ? own(new Texture(contact)) : null;
  if (contactMap) {
    contactMap.colorSpace = NoColorSpace;
    contactMap.needsUpdate = true;
  }
  const contactShadow = (width, depth) => new Mesh(own(new PlaneGeometry(width, depth)), own(new MeshBasicMaterial({
    color: "#000000", alphaMap: contactMap, transparent: true, opacity: 0, depthWrite: false, visible: Boolean(contactMap),
  })));

  // Everything delivered moves together: the envelope and the sheet inside.
  // The group's origin is the envelope's centre, so it turns about it.
  const delivery = new Group();
  // In the booth the open envelope is carried off the counter towards the
  // visitor: the carry turns about the envelope's resting centre, and the
  // inspection's shots ride along with it.
  const carry = new Group();
  const pivot = new Group();
  pivot.position.set(-CENTRE.x, 0, -CENTRE.z);
  carry.position.set(CENTRE.x, 0, CENTRE.z);
  carry.add(pivot);
  pivot.add(delivery);
  scene.add(carry);
  const envelope = new Group();
  envelope.position.set(0, 0, booth ? -ENVELOPE.h / 2 : ENVELOPE.h / 2);
  if (booth) envelope.rotation.y = Math.PI;
  delivery.add(envelope);

  const fibreMap = fibres ? own(new Texture(fibres)) : null;
  if (fibreMap) {
    fibreMap.colorSpace = NoColorSpace;
    fibreMap.wrapS = fibreMap.wrapT = RepeatWrapping;
    fibreMap.repeat.set(5, 7.7);
    fibreMap.anisotropy = anisotropy;
    fibreMap.needsUpdate = true;
  }
  // The body's UV atlas holds the top panel (v < 0.5) and the floor panel.
  const bodyGeometry = own(authored.body);
  {
    const index = bodyGeometry.index.array;
    const uv = bodyGeometry.attributes.uv;
    const top = [];
    const floor = [];
    for (let face = 0; face < index.length; face += 3) {
      const v = uv.getY(index[face]) + uv.getY(index[face + 1]) + uv.getY(index[face + 2]);
      (v > 1.5 ? top : floor).push(index[face], index[face + 1], index[face + 2]);
    }
    bodyGeometry.setIndex([...top, ...floor]);
    bodyGeometry.addGroup(0, top.length, 0);
    bodyGeometry.addGroup(top.length, floor.length, 1);
  }
  // In the booth the top panel carries the close-up kraft: its UVs are
  // laid from the panel's own x and z, left to right as the visitor sees it.
  let topMaterial = own(new MeshStandardMaterial({ color: COLORS.envelope, map: fibreMap, roughness: 0.86 }));
  const kraftUv = (geometry) => {
    const position = geometry.attributes.position;
    const uv = new Float32Array(position.count * 2);
    for (let index = 0; index < position.count; index += 1) {
      uv[index * 2] = (ENVELOPE.w / 2 - position.getX(index)) / ENVELOPE.w;
      uv[index * 2 + 1] = (position.getZ(index) + ENVELOPE.h) / ENVELOPE.h;
    }
    geometry.setAttribute("uv", new BufferAttribute(uv, 2));
  };
  if (booth) {
    const kraft = kraftTextures(fibres);
    const kraftMap = own(new CanvasTexture(kraft.colour));
    kraftMap.colorSpace = SRGBColorSpace;
    kraftMap.anisotropy = anisotropy;
    const kraftBump = own(new CanvasTexture(kraft.height));
    kraftBump.colorSpace = NoColorSpace;
    kraftBump.anisotropy = anisotropy;
    topMaterial = own(new MeshStandardMaterial({ map: kraftMap, bumpMap: kraftBump, bumpScale: 1.6, roughness: 0.92 }));
    kraftUv(bodyGeometry);
  }
  const body = new Mesh(bodyGeometry, [
    topMaterial,
    own(new MeshStandardMaterial({ color: COLORS.inside, roughness: 0.95 })),
  ]);
  body.castShadow = true;
  body.receiveShadow = true;
  const film = new Mesh(own(authored.film), own(new MeshStandardMaterial({
    color: "#ffffff", transparent: true, opacity: 0.16, roughness: 0.14, depthWrite: false,
  })));
  const sealHalf = own(new CanvasTexture(sealHalfTexture()));
  sealHalf.colorSpace = SRGBColorSpace;
  const seal = new Mesh(own(new PlaneGeometry(SEAL.r * 2, SEAL.r)), own(new MeshStandardMaterial({
    map: sealHalf, transparent: true, roughness: 0.5, polygonOffset: true, polygonOffsetUnits: -6,
  })));
  seal.rotation.x = -Math.PI / 2;
  seal.position.set(0, ENVELOPE.top + 0.0004, SEAL.z - SEAL.r / 2);
  seal.receiveShadow = true;
  seal.visible = !booth;
  envelope.add(body, film, seal);
  // The booth's envelope has no window: the film goes, and a patch of the
  // same kraft closes the opening over it.
  if (booth) {
    film.visible = false;
    film.geometry.computeBoundingBox();
    const { min, max } = film.geometry.boundingBox;
    const patchGeometry = own(new PlaneGeometry(max.x - min.x + 0.3, max.z - min.z + 0.3));
    patchGeometry.rotateX(-Math.PI / 2);
    patchGeometry.translate((min.x + max.x) / 2, ENVELOPE.top + 0.0006, (min.z + max.z) / 2);
    kraftUv(patchGeometry);
    const patch = new Mesh(patchGeometry, topMaterial);
    patch.receiveShadow = true;
    envelope.add(patch);
  }
  // The front lies under the floor panel, facing the desk until turned.
  const frontMap = own(new CanvasTexture(frontTexture(fibres)));
  frontMap.colorSpace = SRGBColorSpace;
  frontMap.anisotropy = anisotropy;
  const frontGeometry = own(new PlaneGeometry(ENVELOPE.w, ENVELOPE.h));
  frontGeometry.rotateX(Math.PI / 2);
  frontGeometry.rotateY(Math.PI);
  frontGeometry.translate(0, ENVELOPE.floor * 0.5, -ENVELOPE.h / 2);
  const front = new Mesh(frontGeometry, own(new MeshStandardMaterial({ map: frontMap, roughness: 0.88 })));
  front.castShadow = true;
  front.receiveShadow = true;
  envelope.add(front);

  // The flap is stored open; it is folded around its crease every frame it
  // changes. The same geometry carries an outside and an inside material.
  const flapGeometry = own(authored.flap);
  const flapRest = flapGeometry.attributes.position.array.slice();
  // In the booth the flap is a clear triangle, its sides meeting at the clasp.
  if (booth) {
    for (let index = 0; index < flapRest.length; index += 3) flapRest[index] *= flapNarrowing(flapRest[index + 2]);
    flapGeometry.attributes.position.array.set(flapRest);
  }
  flapGeometry.computeVertexNormals();
  const upward = flapGeometry.attributes.normal.getY(0) > 0;
  const flapMap = (inside) => {
    const texture = own(new CanvasTexture(flapTexture(fibres, inside, booth)));
    texture.colorSpace = SRGBColorSpace;
    texture.anisotropy = anisotropy;
    return texture;
  };
  // Open, the inside faces up; closed, the outside does.
  const flapInside = new Mesh(flapGeometry, own(new MeshStandardMaterial({
    map: flapMap(true), roughness: 0.84, side: upward ? FrontSide : BackSide,
  })));
  const flapOutside = new Mesh(flapGeometry, own(new MeshStandardMaterial({
    map: flapMap(false), roughness: 0.84, side: upward ? BackSide : FrontSide, shadowSide: DoubleSide,
  })));
  flapOutside.castShadow = true;
  flapOutside.receiveShadow = true;
  flapInside.receiveShadow = true;
  envelope.add(flapInside, flapOutside);
  let flapAngle = -1;
  function foldFlap(angle) {
    if (Math.abs(angle - flapAngle) < 1e-5) return;
    flapAngle = angle;
    const position = flapGeometry.attributes.position;
    const length = ENVELOPE.crease;
    const radius = angle > 1e-4 ? length / angle : 0;
    // The booth's flap stands straight, so the sheet can lie on it.
    const bow = booth ? 0 : (0.45 * Math.sin(angle)) / 4.65;
    for (let index = 0; index < position.count; index += 1) {
      const x = flapRest[index * 3];
      const s = flapRest[index * 3 + 2];
      let y = 0;
      let z = s;
      if (radius) {
        if (s <= length) {
          const phi = (angle * s) / length;
          z = radius * Math.sin(phi);
          y = radius * (1 - Math.cos(phi));
        } else if (bow) {
          // Past the crease the flap bows a little while it moves, its tip
          // trailing: the fold angle grows linearly along the flap.
          // Written as products so a vanishing bow (sealed, angle = π) tends
          // to the straight flap instead of cancelling to zero.
          const half = (bow * (s - length)) / 2;
          const reach = (2 * Math.sin(half)) / bow;
          z = radius * Math.sin(angle) + Math.cos(angle + half) * reach;
          y = radius * (1 - Math.cos(angle)) + Math.sin(angle + half) * reach;
        } else {
          z = radius * Math.sin(angle) + (s - length) * Math.cos(angle);
          y = radius * (1 - Math.cos(angle)) + (s - length) * Math.sin(angle);
        }
      }
      position.setXYZ(index, x, ENVELOPE.floor + y, z);
    }
    position.needsUpdate = true;
    flapGeometry.computeVertexNormals();
    flapGeometry.computeBoundingSphere();
  }

  // While sealed, the flap's edge darkens the panel just beyond it.
  const flapEdge = new Mesh(own(flapEdgeGeometry(flapRest, 25)), own(new MeshBasicMaterial({
    color: "#000000", alphaMap: own(new CanvasTexture(fadeStrip())), transparent: true, depthWrite: false,
    polygonOffset: true, polygonOffsetUnits: -6,
  })));
  envelope.add(flapEdge);
  // The open mouth's inner shadow along the body's edge (booth only).
  const mouthMap = own(new CanvasTexture(fadeStrip()));
  mouthMap.flipY = false;
  const mouthShade = new Mesh(own(new PlaneGeometry(ENVELOPE.w - 0.2, 0.9)), own(new MeshBasicMaterial({
    color: "#000000", alphaMap: mouthMap, transparent: true, opacity: 0, depthWrite: false,
    polygonOffset: true, polygonOffsetUnits: -8,
  })));
  mouthShade.rotation.x = -Math.PI / 2;
  mouthShade.position.set(0, ENVELOPE.top + 0.003, -0.45);
  mouthShade.visible = booth;
  envelope.add(mouthShade);

  const envelopeContact = contactShadow(ENVELOPE.w + 2.1, ENVELOPE.h + 2.1);
  envelopeContact.rotation.x = -Math.PI / 2;
  scene.add(envelopeContact);

  // The sheet and everything printed or raised on it.
  const sheet = new Group();
  delivery.add(sheet);
  const sheetContact = contactShadow(PAGE.w + 2, PAGE.h + 2);
  sheetContact.rotation.x = -Math.PI / 2;
  sheetContact.position.set(PAGE.w / 2, -SHEET_Y - 0.001, PAGE.h / 2);
  sheet.add(sheetContact);

  const paperMap = own(new CanvasTexture(paperTexture(grain)));
  paperMap.colorSpace = SRGBColorSpace;
  paperMap.anisotropy = anisotropy;
  const paperGeometry = own(new PlaneGeometry(PAGE.w, PAGE.h, 96, 44));
  paperGeometry.rotateX(-Math.PI / 2);
  paperGeometry.translate(PAGE.w / 2, 0, PAGE.h / 2);
  const paperMaterial = own(new MeshStandardMaterial({ map: paperMap, roughness: 0.88, alphaTest: 0.5, vertexColors: booth }));
  // In the booth the sheet darkens where it is still in the envelope's mouth.
  if (booth) paperGeometry.setAttribute("color", new BufferAttribute(new Float32Array(paperGeometry.attributes.position.count * 3).fill(1), 3));
  if (grain) {
    const bump = own(new Texture(grain));
    bump.wrapS = bump.wrapT = RepeatWrapping;
    bump.repeat.set(PAGE.w, PAGE.h);
    bump.needsUpdate = true;
    paperMaterial.bumpMap = bump;
    paperMaterial.bumpScale = 0.18;
  }
  const paper = new Mesh(paperGeometry, paperMaterial);
  paper.castShadow = true;
  paper.receiveShadow = true;
  sheet.add(paper);

  const printMap = own(new CanvasTexture(printTexture(compact ? 2048 : 4096)));
  printMap.colorSpace = SRGBColorSpace;
  printMap.anisotropy = anisotropy;
  const printGeometry = own(new PlaneGeometry(PRINT.x1 - PRINT.x0, PRINT.z1 - PRINT.z0, 48, 12));
  printGeometry.rotateX(-Math.PI / 2);
  printGeometry.translate((PRINT.x0 + PRINT.x1) / 2, 0, (PRINT.z0 + PRINT.z1) / 2);
  // A constant depth offset: a slope-scaled one would pull the print
  // through the envelope panel just above it while the sheet is inside.
  const print = new Mesh(printGeometry, own(new MeshStandardMaterial({
    map: printMap, transparent: true, roughness: 0.7, depthWrite: false,
    polygonOffset: true, polygonOffsetFactor: 0, polygonOffsetUnits: -6,
  })));
  print.receiveShadow = true;
  sheet.add(print);

  // The part of the sheet outside the mouth bends up towards its edge; the
  // part inside stays flat between the panels. The right edge curls only
  // once the sheet lies on the desk.
  const sheetSurfaces = [paperGeometry, printGeometry].map((geometry) => ({
    geometry, rest: geometry.attributes.position.array.slice(), lift: geometry === printGeometry ? 0.0005 : 0,
  }));
  let sheetPose = "";
  // In the booth the sheet leaves by the far edge and lies up the open flap
  // (`rise`, the flap's angle from flat) until it is clear of it; `shade`
  // darkens it in and just out of the mouth.
  function bendSheet(mouth, bend, settle, rise = null, shade = 0) {
    const key = `${mouth.toFixed(4)}:${bend.toFixed(4)}:${settle.toFixed(4)}:${rise?.toFixed(4)}:${shade.toFixed(3)}`;
    const reach = Math.max(1, PAGE.h - mouth);
    if (key === sheetPose) return;
    sheetPose = key;
    for (const { geometry, rest, lift } of sheetSurfaces) {
      const position = geometry.attributes.position;
      const colour = geometry.attributes.color;
      for (let index = 0; index < position.count; index += 1) {
        const x = rest[index * 3];
        const z = rest[index * 3 + 2];
        if (rise !== null) {
          const beyond = Math.max(0, mouth - z);
          // Clear of the flap's inner face, off it along its normal.
          const clear = 0.12 * Math.min(1, beyond / 0.4) * Math.min(1, rise / 0.1);
          position.setY(index, lift + curl(x) * settle + beyond * Math.sin(rise) + clear * Math.cos(rise));
          position.setZ(index, z + beyond * (1 - Math.cos(rise)) + clear * Math.sin(rise));
          if (colour) {
            const tone = 1 - shade * (1 - MathUtils.smoothstep(beyond, 0, 0.6));
            colour.setXYZ(index, tone, tone, tone * 0.97);
          }
          continue;
        }
        const outside = Math.max(0, z - mouth);
        position.setY(index, lift + curl(x) * settle + bend * (outside / reach) ** 2);
      }
      position.needsUpdate = true;
      if (geometry.attributes.color) geometry.attributes.color.needsUpdate = true;
      geometry.computeVertexNormals();
    }
  }

  // Selection frame around the verified 16 characters.
  const bandWidth = SELECTED.x1 - SELECTED.x0 + 0.08;
  const band = new Group();
  const bandFrame = new Mesh(own(frameGeometry(bandWidth, 0.16, 0.007)),
    own(new MeshBasicMaterial({ color: COLORS.band, transparent: true, depthWrite: false })));
  const bandFill = new Mesh(own(new PlaneGeometry(bandWidth, 0.16)),
    own(new MeshBasicMaterial({ color: COLORS.band, transparent: true, depthWrite: false })));
  bandFill.rotation.x = -Math.PI / 2;
  band.add(bandFill, bandFrame);
  band.position.set((SELECTED.x0 + SELECTED.x1) / 2, 0.0012, SELECTED.z);
  sheet.add(band);

  // Whitespace marks: a round dot for a space, an arrow for a tab.
  const dotGeometry = own(new CylinderGeometry(0.031, 0.033, 0.016, 32));
  dotGeometry.translate(0, 0.008, 0);
  const marks = {
    s: new InstancedMesh(dotGeometry, own(new MeshStandardMaterial({ color: COLORS.space, roughness: 0.34 })),
      cells.filter((cell) => cell.symbol === "s").length),
    T: new InstancedMesh(own(arrowGeometry()), own(new MeshStandardMaterial({ color: COLORS.tab, roughness: 0.3 })),
      cells.filter((cell) => cell.symbol === "T").length),
  };
  for (const mesh of Object.values(marks)) {
    mesh.castShadow = true;
    mesh.receiveShadow = true;
    sheet.add(mesh);
  }
  const slots = { s: 0, T: 0 };
  for (const cell of cells) cell.slot = slots[cell.symbol]++;

  // Cell baselines show where each invisible character sits on the paper.
  const baseline = new InstancedMesh(own(new PlaneGeometry(0.078, 0.006)),
    own(new MeshBasicMaterial({ color: "#3d5552", transparent: true, depthWrite: false })), cells.length);
  baseline.geometry.rotateX(-Math.PI / 2);
  sheet.add(baseline);

  // Bit and decoder labels.
  const atlas = labelAtlas();
  const atlasTexture = own(new CanvasTexture(atlas.element));
  atlasTexture.colorSpace = SRGBColorSpace;
  atlasTexture.anisotropy = anisotropy;
  function label(slot, width) {
    const [sx, sy, sw, sh] = atlas.slots.get(slot);
    const height = width * (sh / sw);
    const geometry = own(new PlaneGeometry(width, height));
    const uv = geometry.attributes.uv;
    const W = atlas.element.width;
    const H = atlas.element.height;
    for (let index = 0; index < uv.count; index += 1) {
      uv.setXY(index, (sx + uv.getX(index) * sw) / W, 1 - (sy + (1 - uv.getY(index)) * sh) / H);
    }
    geometry.rotateX(-Math.PI / 2);
    const mesh = new Mesh(geometry, own(new MeshBasicMaterial({
      map: atlasTexture, transparent: true, depthWrite: false, opacity: 0,
    })));
    sheet.add(mesh);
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
    const rule = new Mesh(own(new PlaneGeometry(CELL * 7.6, 0.006)),
      own(new MeshBasicMaterial({ color: DECODE_INK, transparent: true, depthWrite: false, opacity: 0 })));
    rule.geometry.rotateX(-Math.PI / 2);
    rule.position.set((cells[byte * 8].x + cells[byte * 8 + 7].x) / 2, 0.0015, ROW_Z[0] + LINE * 0.34);
    sheet.add(rule);
    return rule;
  });
  const outputLabels = [...OUTPUT].map((_, column) => {
    const mesh = label(`out:${column}`, CELL);
    mesh.position.set(LEFT + (column + 0.5) * CELL, 0.0015, OUTPUT_Z - 0.02);
    return mesh;
  });
  // A little tighter on a phone, so the whole result fits the portrait view.
  const flagCell = compact && booth ? CELL * 1.85 : CELL * 2;
  const charLabels = DECODED.map((_, index) => {
    const mesh = label(`char:${index}`, flagCell);
    mesh.position.set(LEFT + (index + 0.5) * flagCell, 0.0015, FLAG_Z - 0.04);
    return mesh;
  });

  // turn: 1 front up, 0 flap side up. flap: 0 sealed, 1 open.
  // slide: 0 inside, EDGE edge showing, 1 out. grip: the edge is held.
  // settle: the sheet lies flat and curls.
  // shot: 0 envelope (widening as the sheet comes out), 1 sheet,
  // 2 selected row, 3 decoder output.
  const state = {
    turn: 1, flap: 0, slide: 0, grip: 0, settle: 0,
    shot: 0, band: 0, lift: 0, bits: 0, wave: 0, decode: 0, yaw: 0, tilt: 0,
    // Booth: the envelope's way to the visitor (1 = at the front edge), the
    // red clasp coming loose, and the view from the booth (0) to the sheet (1).
    approach: booth ? 0 : 1, seal: booth ? 0 : 1, view: booth ? 0 : 1,
    // reach: the open envelope carried from the counter (0) to the visitor (1).
    reach: 0,
  };

  // --- Denetim Kulübesi --------------------------------------------------------
  // Built only for the booth opening. Dayı, the tea and the lamp do not move;
  // the rain, the steam and a rare distant lightning flash run in an ambient
  // loop that stops whenever the stage is off screen, the tab is hidden or
  // motion is reduced.
  const ambience = { on: false, last: 0, next: 0, start: -1, value: 0 };
  const sweep = { value: -1 };
  const flashUniform = { value: 0 };
  let rain = null;
  let rainDrops = [];
  const puffs = [];
  let bolt = null;
  let backdrop = null;
  let moustacheMaterial = null;
  let rim = null;
  let bounce = null;
  let lampGlow = null;
  const clasp = new Group();
  const claspPoint = new Vector3();
  // The lamp's direction as seen from Dayı's face, in view space, for the
  // lit edges; and how much of the lamp is on (all of it at the booth).
  const lampDirection = { value: new Vector3() };
  const lampOn = { value: 1 };
  const TEA = { x: CENTRE.x + 16.5, y: 6.4, z: -6 };
  if (booth) {
    desk.visible = false;
    const texture = (source) => {
      const map = own(source instanceof HTMLCanvasElement ? new CanvasTexture(source) : new Texture(source));
      map.colorSpace = SRGBColorSpace;
      map.anisotropy = anisotropy;
      // The authored GLB stores V from the top, as glTF does.
      map.flipY = false;
      map.needsUpdate = true;
      return map;
    };
    const standard = (options) => own(new MeshStandardMaterial(options));
    // Dark aviator lenses: at a flash, a cold reflection crosses both lenses
    // along their curve and ends at their rims.
    // Each lens is turned at its own angle (authoring/kulube_build.py): the
    // band follows the lens's facing, so it sits a little further along on
    // the right lens, and the right lens, turned further from the flash,
    // catches it more faintly.
    const lens = (shift, gain) => {
      const material = standard({ color: "#06080b", roughness: 0.05, metalness: 0.5, transparent: true, opacity: 0.95, side: DoubleSide });
      material.defines = { USE_UV: "" };
      material.onBeforeCompile = (shader) => {
        shader.uniforms.uSweep = sweep;
        shader.uniforms.uFlash = flashUniform;
        shader.fragmentShader = shader.fragmentShader
          .replace("#include <common>", "#include <common>\nuniform float uSweep;\nuniform float uFlash;")
          .replace("#include <dithering_fragment>", `
            float along = vUv.x * 0.78 + vUv.y * 0.6 + normal.x * 0.32 + ${shift.toFixed(3)};
            float band = smoothstep(0.15, 0.0, abs(along - uSweep));
            float rimFade = smoothstep(0.0, 0.1, min(min(vUv.x, 1.0 - vUv.x), min(vUv.y, 1.0 - vUv.y)));
            gl_FragColor.rgb += vec3(0.6, 0.74, 1.0) * band * uFlash * ${gain.toFixed(2)} * rimFade;
            #include <dithering_fragment>`);
      };
      material.customProgramCacheKey = () => `lens:${shift}:${gain}`;
      return material;
    };
    const lenses = { "lens-left": lens(0, 2.5), "lens-right": lens(-0.09, 1.7) };
    moustacheMaterial = standard({ color: "#3a332d", roughness: 0.62, emissive: "#9fb4ff", emissiveIntensity: 0 });
    // Coat fabric: a soft wrinkle field as a bump map over the planar UVs.
    const cloth = (() => {
      const element = canvas(256, 256);
      const context = element.getContext("2d");
      context.fillStyle = "#808080";
      context.fillRect(0, 0, 256, 256);
      for (let i = 0; i < 140; i += 1) {
        const x = (i * 97) % 256;
        const y = (i * 61) % 256;
        const angle = ((i * 37) % 180) * (Math.PI / 180);
        const length = 18 + (i * 13) % 40;
        context.strokeStyle = i % 2 ? "rgba(40,40,40,0.35)" : "rgba(210,210,210,0.3)";
        context.lineWidth = 2 + (i % 3);
        context.beginPath();
        context.moveTo(x, y);
        context.quadraticCurveTo(x + Math.cos(angle) * length * 0.5 + 6, y + Math.sin(angle) * length * 0.5 - 6, x + Math.cos(angle) * length, y + Math.sin(angle) * length);
        context.stroke();
      }
      const map = own(new CanvasTexture(element));
      map.colorSpace = NoColorSpace;
      map.wrapS = map.wrapT = RepeatWrapping;
      map.repeat.set(3, 3);
      map.flipY = false;
      return map;
    })();
    // The counter's wood: grain along its length in the colour map, and the
    // same grain in the roughness, so the wet sheen of the lamp breaks
    // along it.
    const [woodMap, woodWet] = (() => {
      const colour = canvas(1024, 512);
      const wet = canvas(1024, 512);
      const c = colour.getContext("2d");
      const w = wet.getContext("2d");
      c.fillStyle = "#3a2213";
      c.fillRect(0, 0, 1024, 512);
      w.fillStyle = "rgb(0, 90, 0)";
      w.fillRect(0, 0, 1024, 512);
      let seed = 11;
      const random = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
      for (let line = 0; line < 150; line += 1) {
        const y0 = random() * 512;
        const amplitude = 2 + random() * 9;
        const period = 180 + random() * 420;
        const phase = random() * 6.3;
        const dark = random() < 0.6;
        c.strokeStyle = dark ? `rgba(20, 10, 4, ${0.25 + random() * 0.35})` : `rgba(120, 74, 38, ${0.18 + random() * 0.25})`;
        c.lineWidth = 0.8 + random() * 3.2;
        w.strokeStyle = dark ? "rgba(0, 150, 0, 0.55)" : "rgba(0, 25, 0, 0.6)";
        w.lineWidth = c.lineWidth;
        for (const context of [c, w]) {
          context.beginPath();
          for (let x = 0; x <= 1024; x += 16) {
            const y = y0 + Math.sin(x / period * 6.28 + phase) * amplitude;
            if (x) context.lineTo(x, y);
            else context.moveTo(x, y);
          }
          context.stroke();
        }
      }
      return [colour, wet].map((element, index) => {
        const map = own(new CanvasTexture(element));
        map.colorSpace = index ? NoColorSpace : SRGBColorSpace;
        map.wrapS = map.wrapT = RepeatWrapping;
        map.anisotropy = anisotropy;
        return map;
      });
    })();
    // UVs for the counter laid from its own x and z (its planar UVs face the
    // visitor and collapse on the flat top).
    const woodUv = (geometry) => {
      const position = geometry.attributes.position;
      const uv = new Float32Array(position.count * 2);
      for (let index = 0; index < position.count; index += 1) {
        uv[index * 2] = position.getX(index) / 34;
        uv[index * 2 + 1] = (position.getZ(index) - position.getY(index)) / 17;
      }
      geometry.setAttribute("uv", new BufferAttribute(uv, 2));
    };
    // The tea glass: clear, its waist and rim caught by the light along its
    // edges, where the glass is seen at a glancing angle.
    // The wet front edge of the counter: a warm reflection of the lamp, in
    // a band along the edge under the lamp, broken by the grain (strong where
    // the grain is wet, weak where it is dry).
    const wetEdge = (material) => {
      material.onBeforeCompile = (shader) => {
        shader.uniforms.uLampOn = lampOn;
        shader.fragmentShader = shader.fragmentShader
          .replace("#include <common>", "#include <common>\nuniform float uLampOn;")
          .replace("#include <dithering_fragment>", `
            float x = vMapUv.x * 34.0;
            float front = smoothstep(-0.24, -0.04, vMapUv.y) * (1.0 - smoothstep(0.16, 0.3, vMapUv.y));
            float under = exp(-pow((x - ${(CENTRE.x - 6.5).toFixed(2)}) / 5.0, 2.0));
            float wet = pow(saturate(1.0 - roughnessFactor), 1.5);
            gl_FragColor.rgb += vec3(1.0, 0.6, 0.26) * front * under * wet * 0.85 * uLampOn;
            #include <dithering_fragment>`);
      };
      material.customProgramCacheKey = () => "wet-edge";
      return material;
    };
    const glassMaterial = standard({ color: "#ffffff", roughness: 0.03, transparent: true, opacity: 0.22, depthWrite: false, side: DoubleSide });
    glassMaterial.onBeforeCompile = (shader) => {
      shader.fragmentShader = shader.fragmentShader.replace("#include <dithering_fragment>", `
        float facing = abs(dot(normalize(normal), normalize(vViewPosition)));
        float edge = pow(1.0 - facing, 2.2);
        gl_FragColor.rgb += vec3(1.0, 0.86, 0.66) * edge * 0.9;
        gl_FragColor.a = max(gl_FragColor.a, edge * 0.8);
        #include <dithering_fragment>`);
    };
    // The desk lamp's light where it grazes Dayı: only the edges that turn
    // towards the lamp catch it (the moustache's curled points, the collar's
    // edge, the front cuff), so the face itself stays dark behind the
    // aviators. `wrap` lets the light reach round a curl a little.
    // `lean` ([x, y, z, amount]) tips the part's normals towards the surface
    // it lies on, so a fold shades into its sleeve instead of edging out.
    const lampRim = (material, colour, strength, wrap = 0, power = 1.8, lean = null) => {
      material.onBeforeCompile = (shader) => {
        shader.uniforms.uLampDir = lampDirection;
        if (lean) {
          shader.vertexShader = shader.vertexShader
            .replace("#include <common>", "#include <common>\nvarying vec3 vLean;")
            .replace("#include <defaultnormal_vertex>", `#include <defaultnormal_vertex>
              vLean = normalize(normalMatrix * vec3(${lean.slice(0, 3).map((v) => v.toFixed(2)).join(", ")}));`);
          shader.fragmentShader = shader.fragmentShader
            .replace("#include <common>", "#include <common>\nvarying vec3 vLean;")
            .replace("#include <normal_fragment_maps>", `#include <normal_fragment_maps>
              normal = normalize(mix(normal, normalize(vLean), ${lean[3].toFixed(2)}));`);
        }
        shader.fragmentShader = shader.fragmentShader
          .replace("#include <common>", "#include <common>\nuniform vec3 uLampDir;")
          .replace("#include <dithering_fragment>", `
            vec3 n = normalize(normal);
            float edge = pow(1.0 - saturate(dot(n, normalize(vViewPosition))), ${power.toFixed(2)});
            float toward = saturate((dot(n, uLampDir) + ${wrap.toFixed(2)}) / ${(1 + wrap).toFixed(2)});
            gl_FragColor.rgb += vec3(${colour}) * edge * toward * ${strength.toFixed(2)} * uLampOn;
            #include <dithering_fragment>`)
          .replace("uniform vec3 uLampDir;", "uniform vec3 uLampDir;\nuniform float uLampOn;");
        shader.uniforms.uLampOn = lampOn;
      };
      material.customProgramCacheKey = () => `lamp-rim:${colour}:${strength}:${wrap}:${power}:${lean}`;
      return material;
    };
    // The moustache as combed hair. Its bundles' normals lean towards one
    // rounded mass, so each bundle no longer lights as its own band; the
    // lamp's warm sheen runs along the strands, which are combed out from
    // the middle, droop past the mouth and turn up at the points
    // (authoring/kulube_build.py), and breaks into fine strands up close.
    // The moustache is centred on x = 7.5 in the model; `droop` is the slope
    // of its bundles' midline against the distance from there.
    const hair = (material, colour, strength) => {
      material.onBeforeCompile = (shader) => {
        shader.uniforms.uLampDir = lampDirection;
        shader.uniforms.uLampOn = lampOn;
        shader.vertexShader = shader.vertexShader
          .replace("#include <common>", "#include <common>\nvarying vec3 vHairPos;\nvarying vec3 vMass;\nvarying vec3 vStrand;\nvarying vec2 vAcross;")
          .replace("#include <begin_vertex>", `#include <begin_vertex>
            vHairPos = position;
            float d = abs(position.x - 7.5);
            float side = clamp((position.x - 7.5) / 0.6, -1.0, 1.0);
            float droop = -0.15 - 0.45 * smoothstep(1.0, 3.0, d) + 2.3 * smoothstep(3.6, 6.0, d);
            vec3 strand = vec3(1.0, droop * side, -0.5 * smoothstep(0.5, 2.5, d) * side);
            vStrand = normalize(mat3(modelViewMatrix) * strand);
            vAcross = vec2(-strand.y, 1.0);
            vMass = normalize(normalMatrix * ((position - vec3(7.5, 18.6, -25.5)) / vec3(49.0, 3.2, 12.0)));`);
        shader.fragmentShader = shader.fragmentShader
          .replace("#include <common>", "#include <common>\nuniform vec3 uLampDir;\nuniform float uLampOn;\nvarying vec3 vHairPos;\nvarying vec3 vMass;\nvarying vec3 vStrand;\nvarying vec2 vAcross;")
          .replace("#include <normal_fragment_maps>", `#include <normal_fragment_maps>
            normal = normalize(mix(normal, normalize(vMass), 0.6));`)
          .replace("#include <dithering_fragment>", `
            vec3 t = normalize(vStrand);
            vec3 h = normalize(uLampDir + normalize(vViewPosition));
            float th = dot(t, h);
            float sheen = pow(sqrt(max(0.0, 1.0 - th * th)), 24.0);
            float facing = saturate(dot(normal, uLampDir) * 0.6 + 0.4);
            float q = dot(vHairPos.xy, normalize(vAcross)) * 4.0;
            float strands = mix(0.55, 1.0, fract(sin(floor(q) * 91.7) * 4375.85));
            strands = mix(0.8, strands, 1.0 - smoothstep(0.35, 0.9, fwidth(q)));
            gl_FragColor.rgb *= mix(0.8, 1.0, strands);
            gl_FragColor.rgb += vec3(${colour}) * sheen * facing * strands * ${strength.toFixed(2)} * uLampOn;
            #include <dithering_fragment>`);
      };
      material.customProgramCacheKey = () => `hair:${colour}:${strength}`;
      return material;
    };
    const binders = ["#262626", "#3b2a1e", "#1f2a33", "#4a3a26", "#2d2d2a"];
    const coat = { color: "#3b3228", roughness: 0.9, bumpMap: cloth, bumpScale: 2.2, side: DoubleSide };
    const lapel = { color: "#463a2f", roughness: 0.86, bumpMap: cloth, bumpScale: 2.2, side: DoubleSide };
    // Lit edges by part: [pattern, base options, colour, strength, wrap, power, lean].
    const rims = [
      [/^collar$/, coat, "1.0, 0.62, 0.3", 0.55, 0.0],
      [/^lapel/, lapel, "1.0, 0.62, 0.3", 0.55, 0.0],
      // The cloth gathered behind the near cuff: each fold rounds into the
      // lamp's light, the gaps between them stay in shade.
      [/^crease-high-cuff/, { ...coat, color: "#4a3d30" }, "1.0, 0.62, 0.3", 0.6, 0.4, 1.1],
      // The near forearm's upper side turns to the lamp, so its outline
      // stands off the coat behind it.
      [/^forearm-high/, coat, "1.0, 0.64, 0.32", 0.6, 0.3, 1.3],
      [/^cuff-high|^crease-high/, coat, "1.0, 0.64, 0.32", 0.8, 0.1],
      // The sleeves' folds catch the lamp in a soft gradient over their
      // upper edges, so the cloth's weight reads at the booth's distance
      // without a bright line along each fold.
      [/^crease-left/, coat, "1.0, 0.6, 0.3", 0.3, 0.2, 1.1, [-0.6, 0.1, 0.8, 0.3]],
      [/^crease-right/, coat, "1.0, 0.6, 0.3", 0.3, 0.2, 1.1, [0.6, 0.1, 0.8, 0.3]],
      [/^crease-low/, coat, "1.0, 0.6, 0.3", 0.28, 0.2, 1.1],
    ];
    // The far forearm, behind the near one and in its shade, a step darker.
    const coatBehind = { ...coat, color: "#2a231c" };
    const palette = [
      [/^counter-front$|^post|^beam$|^roof$/, { color: "#1b4446", roughness: 0.6 }],
      [/^side-/, { color: "#0c2023", roughness: 0.85 }],
      [/^back-wall$/, { color: "#0a1c20", roughness: 0.85 }],
      [/^shelf|^file-box$/, { color: "#3a2414", roughness: 0.7 }],
      [/^book/, { color: "#5a2f1c", roughness: 0.8 }],
      [/^radio$/, { color: "#5b3a22", roughness: 0.5 }],
      [/^radio-grille$/, { color: "#2a2724", roughness: 0.7 }],
      [/^awning/, { color: "#8a1c1d", roughness: 0.42, side: DoubleSide }],
      [/^forearm-low|^cuff-low/, coatBehind],
      [/^coat$|^upper-arm|^forearm|^collar$|^elbow|^crease|^cuff|^epaulette/, coat],
      [/^lapel/, lapel],
      [/^shirt$/, { color: "#1b1b1d", roughness: 0.8 }],
      [/^hand|^neck$|^head$|^jaw$|^ear|^nose|^cheek|^brow$|^chin$/, { color: "#21170f", roughness: 0.75 }],
      [/^hair$/, { color: "#3b3f44", roughness: 0.6 }],
      [/^hair-tuft/, { color: "#4c5258", roughness: 0.5 }],
      [/^hair-light/, { color: "#9a9ea2", roughness: 0.4 }],
      [/^sideburn/, { color: "#7c8084", roughness: 0.6 }],
      [/^frame|^temple|^bridge/, { color: "#8d7748", roughness: 0.3, metalness: 0.9 }],
      [/^lamp-(base|neck|shade)$/, { color: "#2c312e", roughness: 0.38, metalness: 0.6, side: DoubleSide }],
      [/^pen-cup$/, { color: "#3c3b38", roughness: 0.4, metalness: 0.6 }],
      [/^pen-red$/, { color: "#9b1f1f", roughness: 0.5 }],
      [/^pen-gold$/, { color: "#b08a3a", roughness: 0.3, metalness: 0.8 }],
      [/^pencil-cup$/, { color: "#c99a2e", roughness: 0.6 }],
      [/^tea$/, { color: "#8a3407", emissive: "#4a1502", roughness: 0.06, transparent: true, opacity: 0.9 }],
      [/^spoon$/, { color: "#cfc8bd", roughness: 0.25, metalness: 0.9 }],
    ];
    const materials = new Map();
    const materialFor = (name) => {
      if (lenses[name]) return lenses[name];
      if (/^tea-glass$/.test(name)) return glassMaterial;
      if (/^counter$|^counter-edge$/.test(name)) {
        if (!materials.has("wood")) materials.set("wood", wetEdge(standard({ map: woodMap, roughnessMap: woodWet, roughness: 1, color: "#d8c8bc" })));
        return materials.get("wood");
      }
      if (/^moustache/.test(name)) return moustacheMaterial;
      // Grey running through the moustache, where the lamp finds it.
      if (/^whisker-grey/.test(name)) {
        if (!materials.has("grey")) materials.set("grey", hair(standard({ color: "#514b44", roughness: 0.6 }), "1.0, 0.72, 0.45", 0.55));
        return materials.get("grey");
      }
      if (/^lamp-bulb$/.test(name)) return own(new MeshBasicMaterial({ color: "#ffe2b0", toneMapped: false }));
      if (/^sign$/.test(name)) return standard({ map: texture(signTexture()), roughness: 0.7 });
      if (/^tile$/.test(name)) return standard({ map: texture(tileTexture()), roughness: 0.4 });
      if (/^saucer$/.test(name)) return standard({ map: texture(saucerTexture()), roughness: 0.3 });
      if (/^binder-(\d+)/.test(name)) return standard({ color: binders[Number(name.split("-")[1]) % binders.length], roughness: 0.7 });
      const entry = palette.find(([pattern]) => pattern.test(name));
      const options = entry ? entry[1] : { color: "#333333", roughness: 0.7 };
      const rim = rims.find(([pattern]) => pattern.test(name));
      const key = rim ? rim : options;
      if (!materials.has(key)) {
        materials.set(key, rim ? lampRim(standard(rim[1]), rim[2], rim[3], rim[4], rim[5], rim[6]) : standard(options));
      }
      return materials.get(key);
    };
    hair(moustacheMaterial, "1.0, 0.64, 0.32", 0.4);
    const kiosk = new Group();
    for (const [name, geometry] of Object.entries(kulube)) {
      own(geometry);
      const mesh = new Mesh(geometry, materialFor(name));
      mesh.name = name;
      if (/^counter$/.test(name)) mesh.receiveShadow = true;
      // The front forearm lies over the other: it shades it where they meet.
      if (/^forearm-high|^cuff-high|^hand-right/.test(name)) mesh.castShadow = true;
      if (/^forearm-low|^cuff-low|^hand-left|^coat$|^elbow|^upper-arm/.test(name)) mesh.receiveShadow = true;
      if (/^counter$|^counter-edge$/.test(name)) woodUv(geometry);
      kiosk.add(mesh);
    }
    scene.add(kiosk);

    // The street past the booth, a far plane; the flash lifts it a little.
    const upright = (map) => {
      map.flipY = true;
      return map;
    };
    backdrop = new Mesh(own(new PlaneGeometry(1100, 458)), own(new MeshBasicMaterial({ map: upright(texture(backdropImage)), toneMapped: false })));
    backdrop.position.set(CENTRE.x, 1, -420);
    scene.add(backdrop);
    // Wet pavement in front of and around the booth, at street level.
    const pavement = new Mesh(own(new PlaneGeometry(1200, 700)), standard({ color: "#0b0f15", roughness: 0.16, metalness: 0.2 }));
    pavement.rotation.x = -Math.PI / 2;
    pavement.position.set(CENTRE.x, -34, -150);
    scene.add(pavement);
    bolt = new Mesh(own(new PlaneGeometry(62, 124)), own(new MeshBasicMaterial({
      map: upright(texture(boltTexture())), transparent: true, opacity: 0, blending: AdditiveBlending, depthWrite: false, toneMapped: false,
    })));
    bolt.position.set(CENTRE.x + 240, 150, -410);
    scene.add(bolt);

    // Warm light reflected up from the counter catches the moustache's
    // curled ends; the eyes stay in the glasses' shade.
    bounce = new PointLight("#ff9d55", 0, 30, 1.3);
    // Behind the envelope, so its glow stays on the counter and off the flap.
    bounce.position.set(CENTRE.x, 2.5, -17);
    lampGlow = new PointLight("#ffb46a", 0, 60, 1.1);
    lampGlow.position.set(CENTRE.x - 12.5, 16.5, -1.5);
    // A cold light from the storm, only at a flash, from behind and right.
    rim = new DirectionalLight("#a8bcff", 0);
    rim.position.set(CENTRE.x + 70, 70, -80);
    rim.target.position.set(CENTRE.x, 20, -28);
    scene.add(bounce, lampGlow, rim, rim.target);

    // Rain outside the booth: short streaks, left and right of it.
    const count = compact ? 520 : 900;
    const positions = new Float32Array(count * 6);
    const random = (a, b) => a + Math.random() * (b - a);
    rainDrops = [...Array(count)].map(() => {
      const left = Math.random() < 0.5;
      return {
        x: left ? random(CENTRE.x - 260, CENTRE.x - 44) : random(CENTRE.x + 44, CENTRE.x + 260),
        y: random(-40, 150), z: random(-330, 30), speed: random(150, 230), length: random(4, 8),
      };
    });
    const rainGeometry = own(new BufferGeometry());
    rainGeometry.setAttribute("position", new BufferAttribute(positions, 3));
    rain = new LineSegments(rainGeometry, own(new LineBasicMaterial({ color: "#9cb1d6", transparent: true, opacity: 0.3, depthWrite: false })));
    rain.frustumCulled = false;
    scene.add(rain);
    stepRain(0);

    // Steam over the tea: a few soft puffs that rise, widen and thin out.
    const puff = upright(texture(puffTexture()));
    for (let index = 0; index < 6; index += 1) {
      const mesh = new Mesh(own(new PlaneGeometry(1, 1)), own(new MeshBasicMaterial({ map: puff, transparent: true, opacity: 0, depthWrite: false })));
      mesh.userData.offset = index / 6;
      puffs.push(mesh);
      scene.add(mesh);
    }
    stepSteam(0);

    // The red clasp disc that holds the flap down.
    const red = standard({ color: "#a3171c", roughness: 0.42 });
    const disc = new Mesh(own(new CylinderGeometry(0.72, 0.72, 0.12, 40)), red);
    const button = new Mesh(own(new CylinderGeometry(0.26, 0.28, 0.2, 24)), standard({ color: "#6e0f12", roughness: 0.5 }));
    button.position.y = 0.08;
    disc.castShadow = true;
    clasp.add(disc, button);
    scene.add(clasp);
  }

  function stepRain(dt) {
    if (!rain) return;
    const positions = rain.geometry.attributes.position.array;
    rainDrops.forEach((drop, index) => {
      drop.y -= drop.speed * dt;
      if (drop.y < -40) drop.y += 190;
      const at = index * 6;
      positions[at] = drop.x;
      positions[at + 1] = drop.y;
      positions[at + 2] = drop.z;
      positions[at + 3] = drop.x - drop.length * 0.08;
      positions[at + 4] = drop.y + drop.length;
      positions[at + 5] = drop.z;
    });
    rain.geometry.attributes.position.needsUpdate = true;
  }

  function stepSteam(seconds) {
    for (const mesh of puffs) {
      const t = (seconds / 3.2 + mesh.userData.offset) % 1;
      mesh.position.set(TEA.x + Math.sin(t * 5 + mesh.userData.offset * 9) * 0.5, TEA.y + t * 7, TEA.z);
      mesh.scale.setScalar(0.9 + t * 2.4);
      mesh.material.opacity = 0.32 * Math.sin(Math.PI * t) * (1 - clamp01(state.view * 2));
      mesh.quaternion.copy(camera.quaternion);
    }
  }

  // A single flash: a fast rise, then it fades. Never a strobe.
  function applyFlash(value, sweepAt) {
    ambience.value = value;
    flashUniform.value = value;
    sweep.value = sweepAt;
    if (!booth) return;
    bolt.material.opacity = value;
    backdrop.material.color.setScalar(1 + 0.5 * value);
    rim.intensity = 2.4 * value;
    moustacheMaterial.emissiveIntensity = 0.1 * value;
  }

  function stepFlash(now) {
    // Only over the calm booth, never once the delivery has begun.
    if (ambience.start < 0 && now >= ambience.next && state.approach < 0.01 && state.seal < 0.01 && state.reach < 0.01) ambience.start = now;
    if (ambience.start < 0) return;
    const t = now - ambience.start;
    if (t > 1000) {
      ambience.start = -1;
      ambience.next = now + 7000 + Math.random() * 9000;
      applyFlash(0, -1);
      return;
    }
    const value = t < 70 ? t / 70 : Math.exp(-(t - 70) / 340);
    applyFlash(value, -0.25 + 1.55 * ease(clamp01((t - 30) / 420)));
  }

  function tick(now) {
    if (!ambience.on || disposed) return;
    const dt = ambience.last ? Math.min(0.05, (now - ambience.last) / 1000) : 0;
    ambience.last = now;
    stepRain(dt);
    stepFlash(now);
    render();
    requestAnimationFrame(tick);
  }

  function setAmbient(on) {
    if (!booth || Boolean(on) === ambience.on) return;
    ambience.on = Boolean(on);
    ambience.last = 0;
    if (ambience.on) {
      if (!ambience.next) ambience.next = performance.now() + 3000 + Math.random() * 3000;
      requestAnimationFrame(tick);
    } else {
      ambience.start = -1;
      applyFlash(0, -1);
      invalidate();
    }
  }

  function placeBooth() {
    if (!booth) return;
    const outside = 1 - ease(clamp01(state.view));
    bounce.intensity = 30 * (0.35 + 0.65 * outside);
    lampGlow.intensity = 40 * (0.4 + 0.6 * outside);
    camera.updateMatrixWorld();
    lampDirection.value.copy(LAMP_BULB).sub(DAYI_FACE).normalize().transformDirection(camera.matrixWorldInverse);
    lampOn.value = outside;
    key.intensity = 3.6 - 2.4 * outside + 2.6 * ease(clamp01(state.reach)) * (1 - ease(clamp01(state.view)));
    hemisphere.intensity = 0.36 - 0.2 * outside;
    hemisphere.color.set(outside > 0.5 ? "#7e8fb3" : "#e8f1ec");
    stepSteam(performance.now() / 1000);
    // The clasp works loose, lifts, turns over and drops onto the counter
    // to the left; the flap is free.
    const loose = clamp01(state.seal);
    const arc = Math.sin(Math.PI * loose);
    // It lies in the world: once it has dropped, it stays behind on the
    // counter while the envelope is carried and the view moves in.
    clasp.visible = state.view < 0.6;
    const fixed = claspPoint.set(0, ENVELOPE.top + 0.07, SEAL.z).applyEuler(envelope.rotation).add(envelope.position)
      .applyEuler(delivery.rotation).add(delivery.position);
    const fallen = ease(loose);
    clasp.position.set(fixed.x - 6.2 * fallen, fixed.y * (1 - fallen) + 0.05 * fallen + 2.6 * arc, fixed.z + 1.6 * fallen);
    clasp.rotation.set(delivery.rotation.x * (1 - fallen) + 1.3 * arc, delivery.rotation.y, 4.2 * loose);
  }
  const helper = new Object3D();
  const target = new Vector3();
  let width = 0;
  let height = 0;
  let frameRequested = false;
  let disposed = false;
  let onFrame = null;

  function mixFrames(a, b, t) {
    const mix = (p, q) => p + (q - p) * t;
    return {
      target: a.target.map((value, axis) => mix(value, b.target[axis])),
      fit: [Math.exp(mix(Math.log(a.fit[0]), Math.log(b.fit[0]))), Math.exp(mix(Math.log(a.fit[1]), Math.log(b.fit[1])))],
      az: mix(a.az, b.az),
      el: mix(a.el, b.el),
      fov: mix(a.fov, b.fov),
      height: mix(a.height ?? 0, b.height ?? 0),
      light: a.light.map((value, axis) => mix(value, b.light[axis])),
    };
  }

  function frameAt(shot) {
    const index = MathUtils.clamp(Math.floor(shot), 0, SHOTS.length - 2);
    // Opening the flap draws the view back a little; the sheet coming out
    // draws it back the rest of the way.
    const drawn = ease(clamp01(0.3 * clamp01(state.flap) + 0.7 * (state.slide - EDGE) / (1 - EDGE)));
    const first = mixFrames(FRAMES.envelope, FRAMES.pull, drawn);
    const frame = mixFrames(index === 0 ? first : SHOTS[index], SHOTS[index + 1], ease(clamp01(shot - index)));
    return frame;
  }

  // Where the visitor is handed the open envelope: in front of the booth's
  // eye, a little below the middle of the view, tilted up towards it.
  const eye = new Vector3();
  const ahead = new Vector3();
  const handed = new Vector3();
  const rest = new Vector3(CENTRE.x, 0, CENTRE.z);
  function placeCarry() {
    const reach = booth ? clamp01(state.reach) : 0;
    carry.position.copy(rest);
    carry.rotation.set(0, 0, 0);
    if (reach > 0 && width) {
      const pose = compact ? BOOTH.compact : BOOTH.wide;
      eye.set(...pose.pos);
      ahead.set(...pose.target).sub(eye).normalize();
      const tanV = Math.tan(MathUtils.degToRad(pose.fov) / 2);
      const tanH = tanV * width / height;
      const distance = Math.max(ENVELOPE.w / (HOLD_FILL[compact ? "compact" : "wide"] * 2 * tanH), ENVELOPE.h / (0.9 * 2 * tanV));
      handed.copy(eye).addScaledVector(ahead, distance);
      // Low in the view, so the sheet has room to come up out of it.
      handed.y -= 0.16 * distance * tanV;
      const t = ease(reach);
      // Lifted off the counter first, then brought forward.
      carry.position.lerp(handed, t);
      carry.position.y += 2.2 * Math.sin(Math.PI * Math.min(1, reach * 1.4));
      // Last of all the sheet is turned square to the visitor.
      const square = ease(clamp01((state.view - 0.35) / 0.65));
      carry.rotation.set(HOLD_TILT * ease(clamp01(reach * 1.25)) + (Math.PI / 2 - HOLD_TILT) * square, 0, 0);
    }
    carry.updateMatrixWorld(true);
  }

  // In the booth every shot looks square at the sheet and stays within it,
  // so the paper fills the view to its corners: the shot's region is fitted,
  // the distance capped by the page, and the centre kept on the page. Where
  // the page is too narrow for the region (a portrait screen), the view
  // keeps the inspected text: the file name, the line and the result.
  const TEXT = { x0: LEFT, x1: SELECTED.x1 };
  const lightPoint = new Vector3();
  const pageUp = new Vector3();
  function squareShot(frame, aspect) {
    const tanV = Math.tan(MathUtils.degToRad(frame.fov) / 2);
    const tanH = tanV * aspect;
    const most = Math.min(PAGE.w / 2 / tanH, PAGE.h / 2 / tanV) * 0.99;
    const wanted = Math.max(frame.fit[0] / 2 / tanH, frame.fit[1] / 2 / tanV) * 1.06;
    const distance = Math.min(most, wanted);
    const halfW = distance * tanH;
    const halfH = distance * tanV;
    const x = wanted > most && frame.fit[0] / 2 > halfW ? (TEXT.x0 + TEXT.x1) / 2 : frame.target[0];
    target.set(MathUtils.clamp(x, halfW, PAGE.w - halfW), 0, MathUtils.clamp(frame.target[2], halfH, PAGE.h - halfH));
    const yaw = state.yaw;
    const tilt = state.tilt;
    camera.position.set(
      target.x + distance * Math.sin(yaw) * Math.cos(tilt),
      distance * Math.cos(yaw) * Math.cos(tilt),
      target.z + distance * Math.sin(tilt),
    );
    sheet.localToWorld(camera.position);
    sheet.localToWorld(target);
  }

  function placeCamera() {
    placeCarry();
    const frame = frameAt(state.shot);
    const aspect = width / height;
    if (camera.fov !== frame.fov) {
      camera.fov = frame.fov;
      camera.updateProjectionMatrix();
    }
    const vertical = MathUtils.degToRad(camera.fov);
    const horizontal = 2 * Math.atan(Math.tan(vertical / 2) * aspect);
    const el = MathUtils.clamp(frame.el + state.tilt, 0.32, 1.32);
    const az = frame.az + state.yaw;
    // Fit the frame's width, and its depth as foreshortened by the elevation.
    const distance = Math.max(
      frame.fit[0] / 2 / Math.tan(horizontal / 2),
      (frame.fit[1] * Math.sin(el)) / 2 / Math.tan(vertical / 2),
      (frame.height ?? 0) / 2 / Math.tan(vertical / 2),
    ) * 1.06;
    target.set(...frame.target);
    camera.position.set(
      target.x + distance * Math.sin(az) * Math.cos(el),
      target.y + distance * Math.sin(el),
      target.z + distance * Math.cos(az) * Math.cos(el),
    );
    let light = frame.light;
    if (booth) squareShot(frame, aspect);
    camera.up.set(0, 1, 0);
    // From the booth (view 0) the eye moves to the sheet's shot (view 1).
    if (booth && state.view < 1) {
      const pose = compact ? BOOTH.compact : BOOTH.wide;
      const t = ease(clamp01(state.view));
      const shotPosition = camera.position.clone();
      const shotTarget = target.clone();
      camera.position.set(...pose.pos).lerp(shotPosition, t);
      target.set(...pose.target).lerp(shotTarget, t);
      const fov = pose.fov + (frame.fov - pose.fov) * t;
      if (camera.fov !== fov) {
        camera.fov = fov;
        camera.updateProjectionMatrix();
      }
      light = pose.light.map((value, axis) => value + (frame.light[axis] - value) * t);
    }
    // The sheet's shots keep the page's top up.
    if (booth) {
      pageUp.set(0, 0, -1).applyQuaternion(carry.quaternion);
      camera.up.lerp(pageUp, ease(clamp01(state.view))).normalize();
    }
    camera.lookAt(target);
    const [lx, ly, lz, reach, angle, fillLevel] = light;
    key.target.position.set(lx, ly, lz);
    key.position.set(lx + LIGHT_OFFSET[0] * reach, ly + LIGHT_OFFSET[1] * reach, lz + LIGHT_OFFSET[2] * reach);
    // The lamp stays over the counter; carried towards the visitor the
    // envelope keeps a warm light from the lamp's side (left, above), which
    // throws the open flap's shadow on it; the sheet's own light goes with it.
    if (booth) {
      const held = ease(clamp01(state.reach)) * (1 - ease(clamp01(state.view)));
      if (held > 0) {
        delivery.localToWorld(lightPoint.set(0, 0, 0));
        key.target.position.lerp(lightPoint, held);
        key.position.lerp(lightPoint.add(HELD_LIGHT), held);
      }
      const shotLight = ease(clamp01(state.view));
      key.target.position.lerp(sheet.localToWorld(lightPoint.set(lx, 0, lz)), shotLight);
      key.position.lerp(sheet.localToWorld(lightPoint.set(lx + LIGHT_OFFSET[0] * reach, LIGHT_OFFSET[1] * reach, lz + LIGHT_OFFSET[2] * reach)), shotLight);
    }
    // On the sheet the key's pool takes in the whole view, so no edge of it
    // crosses the page.
    key.angle = booth ? angle + (1.05 - angle) * ease(clamp01(state.view)) : angle;
    if (booth) key.color.lerpColors(COLOR_LAMP, COLOR_KEY, ease(clamp01(state.view)));
    // Faces that stand up, the turning envelope or the lifting flap, face
    // away from the key light; the fill rises while they do.
    const standing = Math.max(Math.sin(Math.PI * clamp01(state.turn)), Math.sin(Math.PI * clamp01(state.flap)));
    // In the booth the lamp lights the flap; the fill boost would light the whole kiosk.
    fill.intensity = fillLevel + 0.9 * standing * (booth ? ease(clamp01(state.view)) : 1);
    // Carried out of the lamp's pool, the envelope is lit from the visitor's side.
    if (booth) fill.intensity += 0.8 * ease(clamp01(state.reach)) * (1 - ease(clamp01(state.view)));
    fill.target.position.copy(target);
    fill.position.set(target.x + 2, target.y + 6, target.z + 14);
  }

  // Turning: the envelope rolls over its long axis, one edge staying on
  // the desk while the other lifts; it is guided back over its place as it
  // comes down. The flap side is up at turn 0.
  function placeDelivery() {
    const angle = Math.PI * clamp01(state.turn);
    const sin = Math.sin(angle);
    const cos = Math.cos(angle);
    const edge = ENVELOPE.w / 2;
    const lift = edge * sin - Math.min(0, THICK * cos) + 0.12 * sin;
    const shift = angle <= Math.PI / 2 ? -edge * (1 - cos) : -edge * sin;
    const away = 1 - ease(clamp01(state.approach));
    const waiting = APPROACH * away;
    const yaw = APPROACH_YAW * away;
    // Propped up about its front edge; it settles flat as it is pushed.
    const prop = booth ? APPROACH_PROP * ease(clamp01(away * 1.6)) : 0;
    const half = ENVELOPE.h / 2;
    delivery.position.set(CENTRE.x + shift, lift + Math.sin(prop) * half, CENTRE.z - waiting - (1 - Math.cos(prop)) * half);
    delivery.rotation.set(prop, yaw, angle);
    envelopeContact.position.set(CENTRE.x + shift * 0.6, -0.001, CENTRE.z - waiting);
    envelopeContact.rotation.set(-Math.PI / 2, 0, yaw);
    // Left behind on the counter as the envelope is lifted away.
    const carriedOff = booth ? clamp01(state.reach * 3) : 0;
    envelopeContact.material.opacity = 0.8 * (1 - clamp01((lift - THICK) / 0.5)) * (1 - carriedOff);
    // A standing envelope would throw a long shadow over the whole desk.
    desk.material.opacity = 0.5 * (1 - 0.75 * sin);
    // In the booth the flap stays standing as the sheet leaves, clear of it
    // (and, square to the sheet, out of view); the sheet straightens.
    const free = booth ? ease(clamp01((state.slide - 0.3) / 0.45)) : 1;
    const flapOpen = Math.PI * (1 - BOOTH_FLAP_OPEN * ease(clamp01(state.flap)));
    foldFlap(booth ? flapOpen : Math.PI * (1 - ease(clamp01(state.flap))));
    flapEdge.material.opacity = 0.5 * (1 - clamp01(state.flap * 6));
    mouthShade.material.opacity = 0.95 * clamp01(state.flap * 2);

    const slide = clamp01(state.slide);
    const offset = INSIDE_Z * (1 - slide);
    if (booth) {
      // Out of the far edge, top first.
      sheet.position.set(-CENTRE.x, SHEET_Y, CENTRE.z - offset - PAGE.h);
      // Out of the mouth it lies up the open flap's inner face.
      const rise = Math.min(flapOpen, Math.PI / 2) * (1 - free);
      bendSheet(-ENVELOPE.h / 2 - sheet.position.z, 0, clamp01(state.settle), rise, 0.5 * (1 - free));
    } else {
      sheet.position.set(-CENTRE.x, SHEET_Y, offset - CENTRE.z);
      const mouth = MOUTH_Z - offset;
      const outside = Math.max(0, PAGE.h - mouth);
      const bend = (0.32 * Math.sin(Math.PI * slide) * (1 - state.settle) + 0.1 * state.grip) * Math.min(1, outside / 4);
      bendSheet(mouth, bend, clamp01(state.settle));
    }
    sheetContact.material.opacity = 0.85 * clamp01(state.settle);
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
    // The delivery first: the booth's shots are framed on the sheet.
    placeDelivery();
    placeCamera();
    placeBooth();
    placeMarks();
    placeLabels();
    renderer.render(scene, camera);
    onFrame?.();
  }

  function invalidate() {
    if (frameRequested || disposed || ambience.on) return;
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

  // Picking: which part is under a client point.
  const raycaster = new Raycaster();
  const pointer = new Vector2();
  const parts = new Map([[front, "front"], [body, "body"], [flapOutside, "flap"], [flapInside, "flap"], [paper, "paper"]]);
  function aim(clientX, clientY) {
    const rect = element.getBoundingClientRect();
    pointer.set(((clientX - rect.left) / rect.width) * 2 - 1, -((clientY - rect.top) / rect.height) * 2 + 1);
    raycaster.setFromCamera(pointer, camera);
    return rect;
  }
  function pick(clientX, clientY) {
    if (!width) return "";
    aim(clientX, clientY);
    const [hit] = raycaster.intersectObjects([...parts.keys()], false);
    return hit ? parts.get(hit.object) : "";
  }

  // The part of the sheet outside the mouth, in canvas pixels. With the
  // flap side up the sheet's local axes are the world's, offset along z.
  const corner = new Vector3();
  const toCanvas = (x, z) => {
    corner.set(x, curl(x) * state.settle, z).applyMatrix4(sheet.matrixWorld).project(camera);
    return [(corner.x + 1) * width / 2, (1 - corner.y) * height / 2];
  };
  function grip() {
    const mouth = MOUTH_Z - sheet.position.z - CENTRE.z;
    const points = [[0, mouth], [PAGE.w, mouth], [0, PAGE.h], [PAGE.w, PAGE.h]].map(([x, z]) => toCanvas(x, z));
    const xs = points.map((point) => point[0]);
    const ys = points.map((point) => point[1]);
    return { left: Math.min(...xs), top: Math.min(...ys), right: Math.max(...xs), bottom: Math.max(...ys) };
  }

  // Where along the sheet a client point holds it (inches from its top).
  function holdAt(clientX, clientY) {
    aim(clientX, clientY);
    const { origin, direction } = raycaster.ray;
    const t = (SHEET_Y - origin.y) / direction.y;
    const x = MathUtils.clamp(origin.x + t * direction.x, 0, PAGE.w);
    const z = origin.z + t * direction.z;
    const offset = INSIDE_Z * (1 - clamp01(state.slide));
    return { x, z: MathUtils.clamp(z - offset, MOUTH_Z - offset, PAGE.h) };
  }

  // How far out the sheet must be for the held point to be under the
  // pointer. The view widens as the sheet comes out, so this is solved
  // against the camera for each candidate.
  function slideUnder(clientY, held) {
    const target = clientY - element.getBoundingClientRect().top;
    const kept = state.slide;
    const screenY = (slide) => {
      state.slide = slide;
      placeCamera();
      camera.updateMatrixWorld();
      corner.set(held.x, SHEET_Y, INSIDE_Z * (1 - slide) + held.z).project(camera);
      return (1 - corner.y) * height / 2;
    };
    let low = EDGE;
    let high = 1;
    let result;
    if (screenY(low) >= target) result = low;
    else if (screenY(high) <= target) result = high;
    else {
      for (let step = 0; step < 18; step += 1) {
        const middle = (low + high) / 2;
        if (screenY(middle) < target) low = middle;
        else high = middle;
      }
      result = (low + high) / 2;
    }
    state.slide = kept;
    placeCamera();
    return result;
  }

  // Compile every material and upload every texture now, so the first
  // frames of the arrival do not stall when the envelope comes into view.
  for (const resource of disposable) if (resource.isTexture) renderer.initTexture(resource);
  renderer.compile(scene, camera);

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
    renderNow: () => (ambience.on ? undefined : render()),
    // The booth's rain, steam and lightning run only while this is on.
    setAmbient,
    flashNow: () => { ambience.next = 0; },
    pick,
    grip,
    holdAt,
    slideUnder,
    // Stage position of the pencil stroke's top end, for the margin note.
    pencil: () => toCanvas(PENCIL.x, PENCIL.top),
    // Stage position of the envelope's front edge, for "Zarfı aç" below it.
    anchor: () => {
      corner.set(0, 0, ENVELOPE.h / 2);
      delivery.localToWorld(corner).project(camera);
      return [(corner.x + 1) * width / 2, (1 - corner.y) * height / 2];
    },
    edge: EDGE,
    set onFrame(callback) { onFrame = callback; },
    get info() { return renderer.info; },
    dispose() {
      disposed = true;
      observer.disconnect();
      for (const resource of disposable) resource.dispose();
      for (const mesh of Object.values(marks)) mesh.dispose();
      baseline.dispose();
      renderer.dispose();
      element.remove();
    },
  };
}
