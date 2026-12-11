// Realtime specimen for whitespace-positive.txt, delivered in an envelope.
// Loaded on demand by specimen.js. The scene is a pure function of `state`,
// so any sequence can restart at any point.
import {
  WebGLRenderer, Scene, PerspectiveCamera, Group, Mesh, InstancedMesh, Object3D,
  BufferGeometry, BufferAttribute, PlaneGeometry, CylinderGeometry, ExtrudeGeometry, Shape,
  MeshStandardMaterial, MeshBasicMaterial, ShadowMaterial, CanvasTexture, Texture,
  HemisphereLight, SpotLight, DirectionalLight, Vector2, Vector3, Raycaster, MathUtils,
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
  row: { target: [SELECTED.x0 + 0.78, 0, SELECTED.z + 0.03], fit: [2.15, 0.9], az: -0.24, el: 0.8, fov: 28, light: [4.2, 0, 2.2, 1, 0.5, 0] },
  resolve: { target: [3.3, 0, 2.55], fit: [6.0, 2.3], az: -0.14, el: 1.02, fov: 28, light: [4.2, 0, 2.2, 1, 0.5, 0] },
};
const SHOTS = [null, FRAMES.ready, FRAMES.row, FRAMES.resolve];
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
function flapTexture(fibres, inside) {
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
  if (inside) {
    context.fillStyle = "rgba(160, 120, 50, 0.28)";
    context.beginPath();
    context.ellipse(middle, tip, 4.2 * scale, 0.55 * scale, 0, Math.PI, Math.PI * 2);
    context.fill();
  } else {
    drawSeal(context, middle, tip, SEAL.r * scale, true);
  }
  return element;
}

// The envelope's front: plain manila with the Dayı mark printed small in a
// corner and a ruled block for the addressee. Canvas top is the far edge.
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

export async function createSpecimenScene(host, { assetBase, compact = false } = {}) {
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
  const camera = new PerspectiveCamera(28, 4 / 3, 0.8, 120);
  const disposable = [];
  const own = (resource) => {
    disposable.push(resource);
    return resource;
  };

  scene.add(new HemisphereLight("#e8f1ec", "#0a1416", 0.36));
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
  scene.add(delivery);
  const envelope = new Group();
  envelope.position.set(0, 0, ENVELOPE.h / 2);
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
  const body = new Mesh(bodyGeometry, [
    own(new MeshStandardMaterial({ color: COLORS.envelope, map: fibreMap, roughness: 0.86 })),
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
  envelope.add(body, film, seal);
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
  flapGeometry.computeVertexNormals();
  const upward = flapGeometry.attributes.normal.getY(0) > 0;
  const flapMap = (inside) => {
    const texture = own(new CanvasTexture(flapTexture(fibres, inside)));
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
    const bow = (0.45 * Math.sin(angle)) / 4.65;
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
  const paperMaterial = own(new MeshStandardMaterial({ map: paperMap, roughness: 0.88, alphaTest: 0.5 }));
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
  function bendSheet(mouth, bend, settle) {
    const key = `${mouth.toFixed(4)}:${bend.toFixed(4)}:${settle.toFixed(4)}`;
    const reach = Math.max(1, PAGE.h - mouth);
    if (key === sheetPose) return;
    sheetPose = key;
    for (const { geometry, rest, lift } of sheetSurfaces) {
      const position = geometry.attributes.position;
      for (let index = 0; index < position.count; index += 1) {
        const x = rest[index * 3];
        const z = rest[index * 3 + 2];
        const outside = Math.max(0, z - mouth);
        position.setY(index, lift + curl(x) * settle + bend * (outside / reach) ** 2);
      }
      position.needsUpdate = true;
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
  const charLabels = DECODED.map((_, index) => {
    const mesh = label(`char:${index}`, CELL * 2);
    mesh.position.set(LEFT + (index + 0.5) * CELL * 2, 0.0015, FLAG_Z - 0.04);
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
  };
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
      light: a.light.map((value, axis) => mix(value, b.light[axis])),
    };
  }

  function frameAt(shot) {
    const index = MathUtils.clamp(Math.floor(shot), 0, SHOTS.length - 2);
    // Opening the flap draws the view back a little; the sheet coming out
    // draws it back the rest of the way.
    const drawn = ease(clamp01(0.3 * clamp01(state.flap) + 0.7 * (state.slide - EDGE) / (1 - EDGE)));
    const first = mixFrames(FRAMES.envelope, FRAMES.pull, drawn);
    return mixFrames(index === 0 ? first : SHOTS[index], SHOTS[index + 1], ease(clamp01(shot - index)));
  }

  function placeCamera() {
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
    ) * 1.06;
    target.set(...frame.target);
    camera.position.set(
      target.x + distance * Math.sin(az) * Math.cos(el),
      target.y + distance * Math.sin(el),
      target.z + distance * Math.cos(az) * Math.cos(el),
    );
    camera.lookAt(target);
    const [lx, ly, lz, reach, angle, fillLevel] = frame.light;
    key.target.position.set(lx, ly, lz);
    key.position.set(lx + LIGHT_OFFSET[0] * reach, ly + LIGHT_OFFSET[1] * reach, lz + LIGHT_OFFSET[2] * reach);
    key.angle = angle;
    // Faces that stand up, the turning envelope or the lifting flap, face
    // away from the key light; the fill rises while they do.
    const standing = Math.max(Math.sin(Math.PI * clamp01(state.turn)), Math.sin(Math.PI * clamp01(state.flap)));
    fill.intensity = fillLevel + 0.9 * standing;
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
    const half = ENVELOPE.w / 2;
    const lift = half * sin - Math.min(0, THICK * cos) + 0.12 * sin;
    const shift = angle <= Math.PI / 2 ? -half * (1 - cos) : -half * sin;
    delivery.position.set(CENTRE.x + shift, lift, CENTRE.z);
    delivery.rotation.set(0, 0, angle);
    envelopeContact.position.set(CENTRE.x + shift * 0.6, -0.001, CENTRE.z);
    envelopeContact.material.opacity = 0.8 * (1 - clamp01((lift - THICK) / 0.5));
    // A standing envelope would throw a long shadow over the whole desk.
    desk.material.opacity = 0.5 * (1 - 0.75 * sin);
    foldFlap(Math.PI * (1 - ease(clamp01(state.flap))));
    flapEdge.material.opacity = 0.5 * (1 - clamp01(state.flap * 6));

    const slide = clamp01(state.slide);
    const offset = INSIDE_Z * (1 - slide);
    sheet.position.set(-CENTRE.x, SHEET_Y, offset - CENTRE.z);
    const mouth = MOUTH_Z - offset;
    const outside = Math.max(0, PAGE.h - mouth);
    const bend = (0.32 * Math.sin(Math.PI * slide) * (1 - state.settle) + 0.1 * state.grip) * Math.min(1, outside / 4);
    bendSheet(mouth, bend, clamp01(state.settle));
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
    placeCamera();
    placeDelivery();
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
    renderNow: render,
    pick,
    grip,
    holdAt,
    slideUnder,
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
