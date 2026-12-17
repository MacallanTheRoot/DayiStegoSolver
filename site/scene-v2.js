// DayıStegoSolver V2 — Realtime Inspection Window & Physical Envelope-to-CaseFile Handoff
import {
  WebGLRenderer, Scene, PerspectiveCamera, Group, Mesh,
  BufferGeometry, BufferAttribute, PlaneGeometry,
  MeshStandardMaterial, MeshBasicMaterial, CanvasTexture, Texture,
  HemisphereLight, SpotLight, DirectionalLight, PointLight, Vector3, MathUtils,
  LineSegments, LineBasicMaterial, AdditiveBlending, Color,
  SRGBColorSpace, NoColorSpace, PCFShadowMap, NeutralToneMapping, RepeatWrapping,
  DoubleSide,
} from "./assets/vendor/three-0.187.0.subset.min.js";

const ease = (t) => t * t * (3 - 2 * t);
const clamp01 = (t) => Math.min(1, Math.max(0, t));

function mkCanvas(w, h) {
  const c = document.createElement("canvas");
  c.width = w;
  c.height = h;
  return c;
}

function loadImage(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error(`Image load failed: ${url}`));
    img.src = url;
  });
}

async function loadGlbMeshes(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`GLB load failed: ${res.status}`);
  const buf = await res.arrayBuffer();
  const view = new DataView(buf);
  if (view.getUint32(0, true) !== 0x46546c67) throw new Error("Invalid GLB");
  const jsonLen = view.getUint32(12, true);
  const json = JSON.parse(new TextDecoder().decode(new Uint8Array(buf, 20, jsonLen)));
  const binStart = 20 + jsonLen + 8;

  const readAcc = (idx) => {
    const acc = json.accessors[idx];
    const bv = json.bufferViews[acc.bufferView];
    const off = binStart + (bv.byteOffset || 0) + (acc.byteOffset || 0);
    const stride = { SCALAR: 1, VEC2: 2, VEC3: 3, VEC4: 4 }[acc.type];
    const count = acc.count * stride;
    if (acc.componentType === 5126) return new Float32Array(buf, off, count);
    if (acc.componentType === 5123) return new Uint16Array(buf, off, count);
    if (acc.componentType === 5125) return new Uint32Array(buf, off, count);
    throw new Error(`Unsupported accessor type: ${acc.componentType}`);
  };

  const out = {};
  for (const node of json.nodes || []) {
    if (node.mesh === undefined) continue;
    const prim = json.meshes[node.mesh].primitives[0];
    const g = new BufferGeometry();
    g.setAttribute("position", new BufferAttribute(readAcc(prim.attributes.POSITION).slice(), 3));
    if (prim.attributes.NORMAL !== undefined) {
      g.setAttribute("normal", new BufferAttribute(readAcc(prim.attributes.NORMAL).slice(), 3));
    }
    if (prim.attributes.TEXCOORD_0 !== undefined) {
      g.setAttribute("uv", new BufferAttribute(readAcc(prim.attributes.TEXCOORD_0).slice(), 2));
    }
    if (prim.indices !== undefined) {
      g.setIndex(new BufferAttribute(readAcc(prim.indices).slice(), 1));
    }
    out[node.name] = g;
  }
  return out;
}

// --- Lightweight Procedural Textures ---------------------------------------

function texBoothWood() {
  const c = mkCanvas(512, 512);
  const g = c.getContext("2d");
  g.fillStyle = "#133b3f";
  g.fillRect(0, 0, 512, 512);
  for (let i = 0; i < 8; i += 1) {
    g.fillStyle = i % 2 ? "rgba(6, 20, 22, 0.28)" : "rgba(34, 82, 84, 0.16)";
    g.fillRect(i * 64, 0, 62, 512);
    g.fillStyle = "rgba(4, 10, 12, 0.72)";
    g.fillRect(i * 64 + 62, 0, 2, 512);
  }
  for (let i = 0; i < 160; i += 1) {
    g.fillStyle = i % 2 ? "rgba(5, 16, 18, 0.22)" : "rgba(70, 112, 108, 0.12)";
    g.fillRect((i * 73) % 512, (i * 41) % 512, 2 + (i % 3), 26 + (i % 48));
  }
  return c;
}

function texWalnutCounter() {
  const col = mkCanvas(1024, 512);
  const wet = mkCanvas(1024, 512);
  const c = col.getContext("2d");
  const w = wet.getContext("2d");
  c.fillStyle = "#341e10";
  c.fillRect(0, 0, 1024, 512);
  w.fillStyle = "rgb(0, 75, 0)";
  w.fillRect(0, 0, 1024, 512);
  let seed = 17;
  const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  for (let i = 0; i < 130; i += 1) {
    const y0 = rnd() * 512;
    const amp = 2 + rnd() * 8;
    const per = 180 + rnd() * 420;
    const ph = rnd() * 6.3;
    const dark = rnd() < 0.6;
    c.strokeStyle = dark ? `rgba(18, 9, 4, ${0.28 + rnd() * 0.35})` : `rgba(116, 70, 34, ${0.2 + rnd() * 0.25})`;
    c.lineWidth = 0.8 + rnd() * 3.0;
    w.strokeStyle = dark ? "rgba(0, 145, 0, 0.55)" : "rgba(0, 24, 0, 0.65)";
    w.lineWidth = c.lineWidth;
    for (const ctx of [c, w]) {
      ctx.beginPath();
      for (let x = 0; x <= 1024; x += 24) {
        const y = y0 + Math.sin((x / per) * 6.28 + ph) * amp;
        if (x) ctx.lineTo(x, y);
        else ctx.moveTo(x, y);
      }
      ctx.stroke();
    }
  }
  return [col, wet];
}

function texSignboard() {
  const c = mkCanvas(1024, 180);
  const g = c.getContext("2d");
  g.fillStyle = "#d2c8ae";
  g.fillRect(0, 0, 1024, 180);
  for (let i = 0; i < 80; i += 1) {
    g.fillStyle = i % 3 === 0 ? "rgba(74, 54, 32, 0.14)" : "rgba(255, 250, 236, 0.10)";
    g.fillRect((i * 113) % 1024, (i * 47) % 180, 22 + (i % 38), 3 + (i % 6));
  }
  g.strokeStyle = "#36291b";
  g.lineWidth = 12;
  g.strokeRect(10, 10, 1004, 160);
  g.strokeStyle = "rgba(118, 52, 24, 0.35)";
  g.lineWidth = 4;
  g.strokeRect(20, 20, 984, 140);
  g.fillStyle = "#15120e";
  g.font = `700 96px "Instrument Sans", sans-serif`;
  g.textAlign = "center";
  g.textBaseline = "middle";
  g.fillText("DENETİM KULÜBESİ", 512, 95);
  return c;
}

function texIznikTile() {
  const c = mkCanvas(512, 512);
  const g = c.getContext("2d");
  g.fillStyle = "#e8e2d3";
  g.fillRect(0, 0, 512, 512);
  g.strokeStyle = "#16447a";
  g.lineWidth = 18;
  g.strokeRect(22, 22, 468, 468);
  g.strokeStyle = "#22858f";
  g.lineWidth = 6;
  g.strokeRect(42, 42, 428, 428);
  g.strokeStyle = "#1d7e85";
  g.lineWidth = 14;
  g.lineCap = "round";
  g.beginPath();
  g.moveTo(256, 420);
  g.quadraticCurveTo(256, 300, 256, 210);
  g.stroke();
  for (const s of [-1, 1]) {
    g.fillStyle = "#1d7e85";
    g.beginPath();
    g.moveTo(256, 370);
    g.quadraticCurveTo(256 + s * 110, 320, 256 + s * 120, 230);
    g.quadraticCurveTo(256 + s * 60, 280, 256, 340);
    g.fill();
  }
  g.fillStyle = "#a8242a";
  g.beginPath();
  g.moveTo(256, 102);
  g.quadraticCurveTo(328, 165, 296, 240);
  g.quadraticCurveTo(256, 265, 216, 240);
  g.quadraticCurveTo(184, 165, 256, 102);
  g.fill();
  g.fillStyle = "#16447a";
  g.beginPath();
  g.ellipse(256, 195, 22, 42, 0, 0, Math.PI * 2);
  g.fill();
  return c;
}

function texRadioDial() {
  const c = mkCanvas(256, 128);
  const g = c.getContext("2d");
  g.fillStyle = "#2a1b0d";
  g.fillRect(0, 0, 256, 128);
  const grad = g.createLinearGradient(0, 0, 256, 0);
  grad.addColorStop(0, "rgba(255, 178, 86, 0.2)");
  grad.addColorStop(0.5, "rgba(255, 206, 122, 0.5)");
  grad.addColorStop(1, "rgba(255, 178, 86, 0.2)");
  g.fillStyle = grad;
  g.fillRect(14, 18, 228, 92);
  g.strokeStyle = "#f2c37c";
  g.lineWidth = 2;
  for (let x = 28; x <= 228; x += 14) {
    g.beginPath();
    g.moveTo(x, 42);
    g.lineTo(x, x % 28 === 0 ? 78 : 62);
    g.stroke();
  }
  g.strokeStyle = "#d94f30";
  g.lineWidth = 3;
  g.beginPath();
  g.moveTo(148, 24);
  g.lineTo(148, 102);
  g.stroke();
  return c;
}

function texSaucer() {
  const c = mkCanvas(256, 32);
  const g = c.getContext("2d");
  for (let i = 0; i < 16; i += 1) {
    g.fillStyle = i % 2 ? "#f1ece4" : "#a82026";
    g.fillRect(i * 16, 0, 16, 32);
  }
  return c;
}

function texEnvelopeFront(logoImg) {
  const c = mkCanvas(1024, 768);
  const g = c.getContext("2d");
  g.fillStyle = "#d5be94";
  g.fillRect(0, 0, 1024, 768);
  for (let i = 0; i < 450; i += 1) {
    g.fillStyle = i % 2 ? "rgba(102, 78, 44, 0.08)" : "rgba(255, 244, 222, 0.08)";
    g.fillRect((i * 137) % 1024, (i * 89) % 768, 14 + (i % 34), 2);
  }
  // Diagonal fold creases on back/top
  g.strokeStyle = "rgba(92, 68, 36, 0.28)";
  g.lineWidth = 4;
  g.beginPath();
  g.moveTo(0, 0);
  g.lineTo(512, 340);
  g.lineTo(1024, 0);
  g.stroke();
  // Burgundy DAYI / DAYI STEGO SOLVER ink print multiplied onto kraft paper below flap/clasp
  if (logoImg) {
    const lw = 500;
    const lh = Math.round(lw * (logoImg.height / logoImg.width));
    g.save();
    g.globalCompositeOperation = "multiply";
    g.globalAlpha = 0.92;
    g.drawImage(logoImg, 512 - lw / 2, 515 - lh / 2, lw, lh);
    g.restore();
  }
  // Bold crimson rubber stamp: DOSYA 001 clearly readable below logo
  g.save();
  g.translate(512, 706);
  g.rotate(-0.015);
  g.globalCompositeOperation = "multiply";
  g.globalAlpha = 0.90;
  g.strokeStyle = "#981c22";
  g.lineWidth = 6;
  g.strokeRect(-155, -34, 310, 68);
  g.fillStyle = "#981c22";
  g.font = `800 46px "JetBrains Mono", monospace`;
  g.textAlign = "center";
  g.textBaseline = "middle";
  g.fillText("DOSYA 001", 0, 2);
  g.restore();
  return c;
}

function texDossierSheet() {
  const c = mkCanvas(1440, 1060);
  const g = c.getContext("2d");
  g.fillStyle = "#f4efe4";
  g.fillRect(0, 0, 1440, 1060);
  // Subtle archival paper ledger bands
  g.fillStyle = "rgba(19, 68, 72, 0.04)";
  for (let y = 160; y < 1000; y += 64) {
    g.fillRect(72, y, 1296, 32);
  }
  // Crimson folder header stamp
  g.strokeStyle = "#9e2025";
  g.lineWidth = 4;
  g.strokeRect(96, 78, 220, 56);
  g.fillStyle = "#9e2025";
  g.font = `700 28px "JetBrains Mono", monospace`;
  g.fillText("DOSYA 001", 122, 116);

  g.fillStyle = "#14191b";
  g.font = `700 44px "JetBrains Mono", monospace`;
  g.fillText("whitespace-positive.txt", 96, 210);
  g.fillStyle = "#485458";
  g.font = `500 24px "JetBrains Mono", monospace`;
  g.fillText("243 B · sha256: 2341d4ab…cc730", 96, 256);

  g.strokeStyle = "rgba(20, 25, 27, 0.2)";
  g.lineWidth = 2;
  g.beginPath();
  g.moveTo(96, 290);
  g.lineTo(1344, 290);
  g.stroke();

  g.fillStyle = "#14191b";
  g.font = `500 34px "JetBrains Mono", monospace`;
  g.fillText("An original synthetic observation.", 96, 390);
  // Dayı's vertical pencil mark right after the sentence
  g.strokeStyle = "#9e2025";
  g.lineWidth = 5;
  g.beginPath();
  g.moveTo(816, 336);
  g.lineTo(816, 424);
  g.stroke();

  g.fillStyle = "#134448";
  g.font = `600 22px "JetBrains Mono", monospace`;
  g.fillText("text_stego:whitespace>binary  ->  FLAG{benchmark_whitespace}", 96, 510);
  return c;
}

function texTeaRing() {
  const c = mkCanvas(128, 128);
  const g = c.getContext("2d");
  const grad = g.createRadialGradient(64, 64, 18, 64, 64, 60);
  grad.addColorStop(0.0, "rgba(255, 224, 150, 0)");
  grad.addColorStop(0.42, "rgba(255, 236, 175, 1.0)");
  grad.addColorStop(0.72, "rgba(255, 200, 110, 0.7)");
  grad.addColorStop(1.0, "rgba(255, 195, 100, 0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 128, 128);
  return c;
}

function texSteamPuff() {
  const c = mkCanvas(64, 64);
  const g = c.getContext("2d");
  const grad = g.createRadialGradient(32, 32, 0, 32, 32, 32);
  grad.addColorStop(0, "rgba(255,255,255,0.52)");
  grad.addColorStop(1, "rgba(255,255,255,0)");
  g.fillStyle = grad;
  g.fillRect(0, 0, 64, 64);
  return c;
}

function texBolt() {
  const c = mkCanvas(256, 512);
  const g = c.getContext("2d");
  const pts = [[152, 0], [130, 118], [150, 146], [102, 290], [126, 312], [74, 512]];
  for (const [w, a] of [[14, 0.14], [5, 0.42], [2, 1.0]]) {
    g.strokeStyle = `rgba(210, 218, 255, ${a})`;
    g.lineWidth = w;
    g.lineJoin = "round";
    g.beginPath();
    pts.forEach(([x, y], i) => (i ? g.lineTo(x, y) : g.moveTo(x, y)));
    g.stroke();
    g.beginPath();
    g.moveTo(102, 290);
    g.lineTo(62, 362);
    g.lineTo(72, 422);
    g.stroke();
  }
  return c;
}

export async function createBoothSceneV2(host, { assetBase, compact = false, software = false } = {}) {
  await document.fonts.load(`700 40px "Instrument Sans"`).catch(() => {});
  await document.fonts.load(`600 32px "JetBrains Mono"`).catch(() => {});

  const [meshes, backdropImg, logoImg] = await Promise.all([
    loadGlbMeshes(new URL("booth_v2.glb", assetBase).href),
    loadImage(new URL("rain_backdrop_v2.webp", assetBase).href),
    loadImage(new URL("dayi-envelope-logo.webp", assetBase).href),
  ]);

  const renderer = new WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
  renderer.setPixelRatio(software ? 0.75 : Math.min(window.devicePixelRatio || 1, compact ? 2 : 1.75));
  renderer.outputColorSpace = SRGBColorSpace;
  renderer.toneMapping = NeutralToneMapping;
  renderer.toneMappingExposure = 1.04;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = PCFShadowMap;
  if (software) {
    renderer.shadowMap.autoUpdate = false;
    renderer.shadowMap.needsUpdate = true;
  }
  renderer.setClearColor(0x05090d, 1);

  const element = renderer.domElement;
  element.className = "booth-canvas";
  element.setAttribute("aria-hidden", "true");

  const anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy());
  const disposable = [];
  const own = (r) => (disposable.push(r), r);
  const tex = (src, srgb = true, flipY = false) => {
    const m = own(src instanceof HTMLCanvasElement ? new CanvasTexture(src) : new Texture(src));
    m.colorSpace = srgb ? SRGBColorSpace : NoColorSpace;
    m.anisotropy = anisotropy;
    m.flipY = flipY;
    m.needsUpdate = true;
    return m;
  };
  const std = (opts) => own(new MeshStandardMaterial(opts));

  const scene = new Scene();
  const camera = new PerspectiveCamera(46, 16 / 9, 0.5, 950);

  // Lights: localized warm tungsten lamp + subtle interior tile fill + cool storm rim
  const hemi = new HemisphereLight("#7c90b6", "#16110c", 0.34);
  const lampKey = new SpotLight("#ffad63", 4.6, 85, 0.92, 0.55, 1.0);
  lampKey.position.set(-10.5, 18.5, -7.5);
  lampKey.target.position.set(0.0, 0.0, 1.0);
  lampKey.castShadow = true;
  lampKey.shadow.mapSize.set(software ? 512 : 1024, software ? 512 : 1024);
  lampKey.shadow.bias = -0.0005;

  const lampBounce = new PointLight("#ff9848", 28, 34, 1.25);
  lampBounce.position.set(0.0, 2.8, -17.5);

  const shelfGlow = new PointLight("#ffb066", 34, 28, 1.2);
  shelfGlow.position.set(15.5, 22.0, -35.5);

  const stormRim = new DirectionalLight("#a8bcff", 0);
  stormRim.position.set(65, 65, -80);
  stormRim.target.position.set(0, 18, -26);
  scene.add(hemi, lampKey, lampKey.target, lampBounce, shelfGlow, stormRim, stormRim.target);

  // Shaders & Materials
  const sweep = { value: -1 };
  const flashU = { value: 0 };
  const lensMat = (shift, gain) => {
    const m = std({ color: "#05070a", roughness: 0.05, metalness: 0.5, transparent: true, opacity: 0.96, side: DoubleSide });
    m.defines = { USE_UV: "" };
    m.onBeforeCompile = (shader) => {
      shader.uniforms.uSweep = sweep;
      shader.uniforms.uFlash = flashU;
      shader.fragmentShader = shader.fragmentShader
        .replace("#include <common>", "#include <common>\nuniform float uSweep;\nuniform float uFlash;")
        .replace("#include <dithering_fragment>", `
          float along = vUv.x * 0.78 + vUv.y * 0.6 + normal.x * 0.3 + ${shift.toFixed(3)};
          float band = smoothstep(0.065, 0.0, abs(along - uSweep));
          float browGlint = smoothstep(0.72, 0.96, vUv.y) * 0.65;
          float rimFade = smoothstep(0.0, 0.1, min(min(vUv.x, 1.0 - vUv.x), min(vUv.y, 1.0 - vUv.y)));
          gl_FragColor.rgb += vec3(0.68, 0.74, 1.0) * (band + browGlint) * uFlash * ${gain.toFixed(2)} * rimFade;
          #include <dithering_fragment>`);
    };
    m.customProgramCacheKey = () => `v2lens:${shift}:${gain}`;
    return m;
  };
  const lensLeft = lensMat(0, 1.55);
  const lensRight = lensMat(-0.08, 1.15);

  const glassMat = std({ color: "#ffffff", roughness: 0.04, transparent: true, opacity: 0.20, depthWrite: false, side: DoubleSide });
  glassMat.onBeforeCompile = (shader) => {
    shader.fragmentShader = shader.fragmentShader.replace("#include <dithering_fragment>", `
      float facing = abs(dot(normalize(normal), normalize(vViewPosition)));
      float edge = pow(1.0 - facing, 2.1);
      gl_FragColor.rgb += vec3(1.0, 0.88, 0.70) * edge * 0.95;
      gl_FragColor.a = max(gl_FragColor.a, edge * 0.82);
      #include <dithering_fragment>`);
  };

  const winPaneMat = std({ color: "#9eb8d0", roughness: 0.12, transparent: true, opacity: 0.10, depthWrite: false, side: DoubleSide });

  const boothWood = tex(texBoothWood());
  boothWood.wrapS = boothWood.wrapT = RepeatWrapping;
  boothWood.repeat.set(2, 2);

  const [walnutCol, walnutWet] = texWalnutCounter();
  const walnutColMap = tex(walnutCol);
  const walnutWetMap = tex(walnutWet, false);
  walnutColMap.wrapS = walnutColMap.wrapT = walnutWetMap.wrapS = walnutWetMap.wrapT = RepeatWrapping;
  const counterMat = std({ map: walnutColMap, roughnessMap: walnutWetMap, roughness: 0.85, color: "#d8c8bc" });

  const moustacheMat = std({ color: "#3d3630", roughness: 0.58, emissive: "#9cb0ff", emissiveIntensity: 0 });
  const moustacheGreyMat = std({ color: "#5e574f", roughness: 0.55, emissive: "#b8c6ff", emissiveIntensity: 0 });
  const signTex = tex(texSignboard());
  const signMat = std({ map: signTex, emissiveMap: signTex, emissive: "#ffe4be", emissiveIntensity: 0.45, roughness: 0.65 });
  const tileMat = std({ map: tex(texIznikTile()), roughness: 0.35 });
  const dialTex = tex(texRadioDial());
  const dialMat = std({ map: dialTex, emissiveMap: dialTex, emissive: "#ffaa44", emissiveIntensity: 0.6, roughness: 0.3 });
  const saucerMat = std({ map: tex(texSaucer()), roughness: 0.3 });

  const palette = [
    [/^win-frame|^win-header|^win-roof|^win-bracket|^win-mullion|^counter-front/, { map: boothWood, color: "#bcd4d2", roughness: 0.62 }],
    [/^win-side-wall|^win-back-post|^back-wall/, { map: boothWood, color: "#6a8888", roughness: 0.82 }],
    [/^sign-bolt/, { color: "#524234", roughness: 0.4, metalness: 0.7 }],
    [/^awning/, { color: "#881b1c", roughness: 0.44, side: DoubleSide }],
    [/^shelf|^case-box$|^tile-frame/, { color: "#3a2414", roughness: 0.7 }],
    [/^case-box-latch/, { color: "#b89348", roughness: 0.3, metalness: 0.85 }],
    [/^binder-|^book-/, { color: "#422b1e", roughness: 0.75 }],
    [/^radio-body/, { color: "#5b3a22", roughness: 0.5 }],
    [/^radio-grille/, { color: "#282420", roughness: 0.72 }],
    [/^radio-knob/, { color: "#2b2018", roughness: 0.35, metalness: 0.4 }],
    [/^radio-antenna/, { color: "#a4a8ad", roughness: 0.28, metalness: 0.9 }],
    [/^dayi-head|^dayi-neck|^dayi-ear|^dayi-hand|^dayi-fingers/, { color: "#261a11", roughness: 0.72 }],
    [/^dayi-hair-cap|^dayi-hair-lock/, { color: "#43484e", roughness: 0.55 }],
    [/^dayi-hair-silver|^dayi-sideburn/, { color: "#92979c", roughness: 0.45 }],
    [/^dayi-frame|^dayi-temple|^dayi-bridge/, { color: "#8e7848", roughness: 0.28, metalness: 0.9 }],
    [/^dayi-coat|^dayi-lapel|^dayi-collar|^dayi-arm|^dayi-upper|^dayi-forearm|^dayi-cuff/, { color: "#3c3227", roughness: 0.88, side: DoubleSide }],
    [/^dayi-shirt/, { color: "#19191b", roughness: 0.8 }],
    [/^lamp-(base|neck|hood)/, { color: "#2a302d", roughness: 0.38, metalness: 0.6, side: DoubleSide }],
    [/^pen-cup/, { color: "#3c3b38", roughness: 0.4, metalness: 0.6 }],
    [/^pen-red/, { color: "#9b1f1f", roughness: 0.5 }],
    [/^pen-gold/, { color: "#b08a3a", roughness: 0.3, metalness: 0.8 }],
    [/^pen-pencil/, { color: "#c99a2e", roughness: 0.6 }],
    [/^tea-spoon/, { color: "#d4cdc2", roughness: 0.22, metalness: 0.92 }],
  ];
  const teaRipple = { value: -1 };
  const teaRippleAmp = { value: 0 };
  const teaMat = std({ color: "#6c0a04", emissive: "#440802", roughness: 0.05, transparent: true, opacity: 0.92 });
  teaMat.onBeforeCompile = (shader) => {
    shader.uniforms.uTeaRipple = teaRipple;
    shader.uniforms.uTeaAmp = teaRippleAmp;
    shader.vertexShader = shader.vertexShader
      .replace("#include <common>", "#include <common>\nvarying vec3 vTeaWPos;")
      .replace("#include <begin_vertex>", "#include <begin_vertex>\nvTeaWPos = (modelMatrix * vec4(transformed, 1.0)).xyz;");
    shader.fragmentShader = shader.fragmentShader
      .replace("#include <common>", "#include <common>\nuniform float uTeaRipple;\nuniform float uTeaAmp;\nvarying vec3 vTeaWPos;")
      .replace("#include <dithering_fragment>", `
        if (uTeaRipple >= 0.0 && vTeaWPos.y > 5.38) {
          vec2 d = vTeaWPos.xz - vec2(16.72, -6.08);
          float r = length(d);
          float front = uTeaRipple * 1.55;
          float band = exp(-pow((r - front) / 0.42, 2.0));
          float wave = (0.55 + 0.45 * sin((r - front) * 14.0)) * band * uTeaAmp;
          float rimGlow = smoothstep(0.75, 1.35, r) * band * uTeaAmp * 0.65;
          float lampDir = max(0.0, dot(normalize(vec2(-0.78, -0.45)), normalize(d + vec2(0.001))));
          float glint = (0.55 + 0.90 * lampDir) * max(0.0, wave + rimGlow);
          gl_FragColor.rgb += vec3(1.0, 0.85, 0.50) * glint * 2.5;
        }
        #include <dithering_fragment>`);
  };
  teaMat.customProgramCacheKey = () => "v2tea-ripple";

  const matCache = new Map();
  const matFor = (name) => {
    if (name === "dayi-lens-left") return lensLeft;
    if (name === "dayi-lens-right") return lensRight;
    if (name === "tea-glass") return glassMat;
    if (name === "tea-liquid") return teaMat;
    if (name.startsWith("win-glass-")) return winPaneMat;
    if (name === "counter-top" || name === "counter-lip") return counterMat;
    if (name === "sign-board") return signMat;
    if (name === "tile-face") return tileMat;
    if (name === "radio-dial") return dialMat;
    if (name === "tea-saucer") return saucerMat;
    if (name.startsWith("dayi-moustache-grey")) return moustacheGreyMat;
    if (name.startsWith("dayi-moustache")) return moustacheMat;
    if (name === "lamp-bulb") return own(new MeshBasicMaterial({ color: "#ffe4b4", toneMapped: false }));
    const entry = palette.find(([re]) => re.test(name));
    const opts = entry ? entry[1] : { color: "#2f3335", roughness: 0.7 };
    if (!matCache.has(opts)) matCache.set(opts, std(opts));
    return matCache.get(opts);
  };

  // Assemble Booth & Dayı vs Movable Envelope/Dossier, Head, Right Arm IK, and Spoon Pivot
  const boothGroup = new Group();
  const headGroup = new Group();
  headGroup.position.set(0, 17.6, -27.4);
  const upperRightGroup = new Group();
  const forearmRightGroup = new Group();
  const handRightGroup = new Group();
  const spoonPivot = new Group();
  spoonPivot.position.set(17.716, 6.51, -6.394);
  const envGroup = new Group();
  envGroup.position.set(0.0, 0.04, -2.2); // Rests slightly back until Dayı pushes it forward
  envGroup.rotation.y = -0.09;

  let envFlap = null;
  let envClaspGroup = new Group();
  let dossierMesh = null;
  let sheetMat = null;
  const headRe = /^dayi-(head|ear-|hair-|sideburn-|lens-|frame-|temple-|bridge-|moustache-)/;

  for (const [name, geom] of Object.entries(meshes)) {
    own(geom);
    if (name === "env-body") {
      const envMat = std({ map: tex(texEnvelopeFront(logoImg)), roughness: 0.82 });
      const m = new Mesh(geom, envMat);
      m.castShadow = true;
      m.receiveShadow = true;
      envGroup.add(m);
    } else if (name === "env-flap") {
      const flapMat = std({ color: "#ccb488", roughness: 0.84, side: DoubleSide });
      envFlap = new Mesh(geom, flapMat);
      envFlap.position.set(0, 0.24, -5.7);
      envFlap.castShadow = true;
      envGroup.add(envFlap);
    } else if (name === "env-clasp") {
      const claspMat = std({ color: "#9e191f", roughness: 0.4 });
      const m = new Mesh(geom, claspMat);
      m.castShadow = true;
      const twinePts = new Float32Array([
        0, 0.1, 0, -1.6, 0.16, 0.8,
        -1.6, 0.16, 0.8, -2.9, 0.02, 0.1,
        0, 0.1, 0, -1.2, 0.14, -0.7,
      ]);
      const tGeo = own(new BufferGeometry());
      tGeo.setAttribute("position", new BufferAttribute(twinePts, 3));
      const twine = new LineSegments(tGeo, own(new LineBasicMaterial({ color: "#ece0c8", transparent: true, opacity: 0.9 })));
      envClaspGroup.add(m, twine);
      envClaspGroup.position.set(0, 0.28, -1.1);
      envGroup.add(envClaspGroup);
    } else if (name === "dossier-sheet") {
      const sheetTex = tex(texDossierSheet());
      sheetMat = std({ map: sheetTex, emissiveMap: sheetTex, emissive: "#f7f1e3", emissiveIntensity: 0.18, roughness: 0.72, side: DoubleSide });
      dossierMesh = new Mesh(geom, sheetMat);
      dossierMesh.position.set(0, 0.15, 0);
      dossierMesh.visible = false;
      scene.add(dossierMesh);
    } else if (name === "dayi-upper-right") {
      upperRightGroup.add(new Mesh(geom, matFor(name)));
    } else if (name === "dayi-forearm-right" || name === "dayi-cuff-right") {
      forearmRightGroup.add(new Mesh(geom, matFor(name)));
    } else if (name === "dayi-hand-right" || name === "dayi-fingers-push") {
      handRightGroup.add(new Mesh(geom, matFor(name)));
    } else if (name === "tea-spoon") {
      const m = new Mesh(geom, matFor(name));
      m.position.set(-17.716, -6.51, 6.394);
      spoonPivot.add(m);
    } else if (headRe.test(name)) {
      const m = new Mesh(geom, matFor(name));
      m.position.set(0, -17.6, 27.4);
      headGroup.add(m);
    } else {
      const m = new Mesh(geom, matFor(name));
      m.name = name;
      if (name === "counter-top") m.receiveShadow = true;
      boothGroup.add(m);
    }
  }
  scene.add(boothGroup, headGroup, upperRightGroup, forearmRightGroup, handRightGroup, spoonPivot, envGroup);

  // Backdrop & Bolt
  const backdrop = new Mesh(
    own(new PlaneGeometry(1200, 560)),
    own(new MeshBasicMaterial({ map: tex(backdropImg, true, true), toneMapped: false }))
  );
  backdrop.position.set(0, 36, -420);
  scene.add(backdrop);

  const bolt = new Mesh(
    own(new PlaneGeometry(62, 124)),
    own(new MeshBasicMaterial({ map: tex(texBolt(), true, true), transparent: true, opacity: 0, blending: AdditiveBlending, depthWrite: false, toneMapped: false }))
  );
  bolt.position.set(220, 145, -405);
  scene.add(bolt);

  // Rain streaks outside booth
  const rainCount = software ? 280 : 680;
  const rainPos = new Float32Array(rainCount * 6);
  const rnd = (a, b) => a + Math.random() * (b - a);
  const drops = [...Array(rainCount)].map(() => {
    const left = Math.random() < 0.5;
    return {
      x: left ? rnd(-240, -34) : rnd(34, 240),
      y: rnd(-40, 150),
      z: rnd(-320, 25),
      speed: rnd(155, 235),
      len: rnd(4, 8),
    };
  });
  const rainGeo = own(new BufferGeometry());
  rainGeo.setAttribute("position", new BufferAttribute(rainPos, 3));
  const rain = new LineSegments(rainGeo, own(new LineBasicMaterial({ color: "#9db3d8", transparent: true, opacity: 0.34, depthWrite: false })));
  rain.frustumCulled = false;
  scene.add(rain);

  // Subtle warm desk-lamp ripple ring on tea surface (only visible during storm reaction)
  const teaRingMat = own(new MeshBasicMaterial({
    map: tex(texTeaRing(), true, true),
    transparent: true,
    opacity: 0,
    blending: AdditiveBlending,
    depthWrite: false,
    side: DoubleSide,
    toneMapped: false,
  }));
  const teaRing = new Mesh(own(new PlaneGeometry(2.5, 2.5)), teaRingMat);
  teaRing.rotation.x = -Math.PI / 2;
  teaRing.position.set(16.5, 5.56, -6.0);
  teaRing.renderOrder = 5;
  teaRing.visible = false;
  scene.add(teaRing);

  // Steam wisps over tulip tea glass
  const puffTex = tex(texSteamPuff(), true, true);
  const puffs = [];
  for (let i = 0; i < 12; i += 1) {
    const p = new Mesh(own(new PlaneGeometry(1, 1)), own(new MeshBasicMaterial({ map: puffTex, transparent: true, opacity: 0, depthWrite: false })));
    p.userData.offset = i / 12;
    puffs.push(p);
    scene.add(p);
  }

  // Animation state
  const state = {
    gaze: 0,       // 0..1 Dayı lowers gaze toward envelope
    reach: 0,      // 0..1 right hand uncrosses to far edge of envelope
    push: 0,       // 0..1 fingertips push envelope forward
    withdraw: 0,   // 0..1 hand lifts and returns to folded rest
    clasp: 0,      // 0..1 clasp pops off to left
    flap: 0,       // 0..1 flap rotates around fold
    extract: 0,    // 0..1 sheet clears envelope
    handoff: 0,    // 0..1 sheet & camera travel straight toward each other -> full viewport
  };

  const ambience = { on: false, last: 0, next: 0, start: -1, value: 0 };
  const teaQuake = { start: -1 };
  let disposed = false;
  let width = 1;
  let height = 1;
  let isCompact = compact;

  const SHOULDER_R = new Vector3(11.8, 11.8, -27.2);
  const W_IDLE = new Vector3(-8.2, 7.8, -17.9);
  const W_MID = new Vector3(5.2, 5.4, -13.5);
  const W_CONTACT = new Vector3(1.6, 1.15, -10.8);
  const W_END = new Vector3(1.6, 1.05, -8.4);
  const POLE_IDLE = new Vector3(15.0, 2.0, -18.5);
  const POLE_REACH = new Vector3(13.8, 9.5, -19.5);

  function solveArmIK(S, W, L1, L2, pole) {
    const dir = new Vector3().subVectors(W, S);
    const d = Math.max(2.0, Math.min(L1 + L2 - 0.05, dir.length()));
    const u = dir.normalize();
    const a = (L1 * L1 + d * d - L2 * L2) / (2 * d);
    const h = Math.sqrt(Math.max(0, L1 * L1 - a * a));
    const p = new Vector3().subVectors(pole, S);
    const perp = p.addScaledVector(u, -p.dot(u));
    if (perp.lengthSq() < 1e-4) perp.set(1, 0, 0);
    perp.normalize();
    return new Vector3().copy(S).addScaledVector(u, a).addScaledVector(perp, h);
  }

  function stepRain(dt) {
    const arr = rain.geometry.attributes.position.array;
    for (let i = 0; i < drops.length; i += 1) {
      const d = drops[i];
      d.y -= d.speed * dt;
      if (d.y < -40) d.y += 190;
      const k = i * 6;
      arr[k] = d.x; arr[k + 1] = d.y; arr[k + 2] = d.z;
      arr[k + 3] = d.x - d.len * 0.08; arr[k + 4] = d.y + d.len; arr[k + 5] = d.z;
    }
    rain.geometry.attributes.position.needsUpdate = true;
  }

  function stepSteam(sec) {
    const fade = 1 - clamp01(state.handoff * 2.5);
    for (const m of puffs) {
      const u = (sec / 3.2 + m.userData.offset) % 1;
      m.position.set(16.5 + Math.sin(u * 5 + m.userData.offset * 9) * 0.45, 6.4 + u * 7.2, -6.0);
      m.scale.setScalar(0.85 + u * 2.3);
      m.material.opacity = 0.34 * Math.sin(Math.PI * u) * fade;
      m.quaternion.copy(camera.quaternion);
    }
  }

  function applyFlash(val, sw) {
    ambience.value = val;
    flashU.value = val;
    sweep.value = sw;
    bolt.material.opacity = val;
    backdrop.material.color.setScalar(1 + 0.55 * val);
    stormRim.intensity = 3.1 * val;
    moustacheMat.emissiveIntensity = 0.14 * val;
    moustacheGreyMat.emissiveIntensity = 0.18 * val;
    signMat.emissiveIntensity = 0.45 + 0.30 * val;
  }

  function applyTeaReaction(dt) {
    if (dt < 0 || dt > 1850) {
      teaQuake.start = -1;
      teaRipple.value = -1;
      teaRippleAmp.value = 0;
      teaRing.visible = false;
      teaRingMat.opacity = 0;
      spoonPivot.rotation.set(0, 0, 0);
      return;
    }
    const rp = clamp01(dt / 1450);
    teaRipple.value = rp;
    teaRippleAmp.value = Math.sin(Math.PI * rp) * Math.exp(-rp * 1.15);
    teaRing.visible = rp < 0.98;
    teaRing.scale.setScalar(0.55 + rp * 0.95);
    teaRingMat.opacity = 0.95 * Math.sin(Math.PI * rp) * Math.exp(-rp * 0.65);
    const ang = 0.13 * Math.exp(-dt / 620) * Math.sin((dt / 1000) * Math.PI * 3.8);
    spoonPivot.rotation.set(ang * 0.35, 0, ang);
  }

  function stepTea(now) {
    if (teaQuake.start < 0 || now < teaQuake.start) return;
    applyTeaReaction(now - teaQuake.start);
  }

  function resetTea() {
    teaQuake.start = -1;
    teaRipple.value = -1;
    teaRippleAmp.value = 0;
    teaRing.visible = false;
    teaRingMat.opacity = 0;
    spoonPivot.rotation.set(0, 0, 0);
  }

  function stepFlash(now) {
    if (ambience.start < 0 && now >= ambience.next && state.reach < 0.01 && state.clasp < 0.01) {
      ambience.start = now;
      teaQuake.start = now + 320;
    }
    if (ambience.start < 0) return;
    const t = now - ambience.start;
    if (t > 950) {
      ambience.start = -1;
      ambience.next = now + 8000 + Math.random() * 6000;
      applyFlash(0, -1);
      return;
    }
    const val = t < 65 ? t / 65 : Math.exp(-(t - 65) / 310);
    applyFlash(val, -0.2 + 1.45 * ease(clamp01((t - 25) / 400)));
  }

  function render() {
    if (disposed || !width) return;

    // 0. Head gaze + Articulated Right Arm 2-bone IK + Envelope Push
    headGroup.rotation.x = 0.21 * ease(clamp01(state.gaze));

    const rc = clamp01(state.reach);
    const ps = ease(clamp01(state.push));
    const wd = ease(clamp01(state.withdraw));

    let wrist = W_IDLE.clone();
    let pole = POLE_IDLE.clone();
    let handBlend = 0;
    if (wd > 0.001) {
      wrist.lerpVectors(W_END, W_IDLE, wd);
      wrist.y += Math.sin(Math.PI * wd) * 2.2;
      pole.lerpVectors(POLE_REACH, POLE_IDLE, wd);
      handBlend = 1 - wd;
    } else if (ps > 0.001) {
      wrist.lerpVectors(W_CONTACT, W_END, ps);
      pole.copy(POLE_REACH);
      handBlend = 1;
    } else if (rc > 0.001) {
      const e1 = ease(clamp01(rc * 2));
      const e2 = ease(clamp01((rc - 0.45) / 0.55));
      wrist.lerpVectors(W_IDLE, W_MID, e1);
      if (rc > 0.45) wrist.lerp(W_CONTACT, e2);
      pole.lerpVectors(POLE_IDLE, POLE_REACH, ease(rc));
      handBlend = ease(rc);
    }

    const elbow = solveArmIK(SHOULDER_R, wrist, 10.6, 17.5, pole);
    upperRightGroup.position.copy(SHOULDER_R);
    upperRightGroup.lookAt(elbow);
    forearmRightGroup.position.copy(elbow);
    forearmRightGroup.lookAt(wrist);
    const forearmDir = new Vector3().subVectors(wrist, elbow).normalize();
    handRightGroup.position.copy(wrist).addScaledVector(forearmDir, -0.85);
    const pushDir = new Vector3(0.0, -0.24, 1.0).normalize();
    const handDir = new Vector3().lerpVectors(forearmDir, pushDir, handBlend).normalize();
    handRightGroup.lookAt(handRightGroup.position.clone().add(handDir));

    const envZ = -2.2 + 2.4 * ps;
    envGroup.position.set(0.0, 0.04, envZ);
    envGroup.rotation.y = -0.09 + 0.04 * ps;

    // 1. Clasp release
    const cl = ease(clamp01(state.clasp));
    envClaspGroup.position.set(-cl * 4.8, 0.28 + Math.sin(Math.PI * cl) * 1.4, -1.1 + cl * 0.4);
    envClaspGroup.rotation.set(cl * 0.8, cl * 1.6, cl * 2.1);

    // 2. Flap rotation around fold (-5.7)
    const fl = ease(clamp01(state.flap));
    if (envFlap) envFlap.rotation.x = -2.75 * fl;

    // 3. Sheet extraction & straight-toward-viewer handoff
    const ex = ease(clamp01(state.extract));
    const ho = ease(clamp01(state.handoff));

    // Base camera pose (Desktop vs Portrait-Mobile)
    const basePos = isCompact ? new Vector3(1.5, 13.5, 68.0) : new Vector3(0, 12.2, 43.5);
    const baseTgt = isCompact ? new Vector3(1.2, 11.0, -20.0) : new Vector3(0, 12.8, -24.0);
    const baseFov = isCompact ? 64 : 46;

    // Camera moves straight forward to meet the incoming dossier
    const endCamPos = new Vector3(0, 10.5, 22.0);
    const endCamTgt = new Vector3(0, 10.5, 0.0);
    camera.position.lerpVectors(basePos, endCamPos, ho);
    const lookTgt = new Vector3().lerpVectors(baseTgt, endCamTgt, ho);
    camera.fov = MathUtils.lerp(baseFov, 36, ho);
    camera.updateProjectionMatrix();
    camera.lookAt(lookTgt);

    if (dossierMesh) {
      dossierMesh.visible = fl > 0.25 || ex > 0.01 || ho > 0.01;
      // Extract from envelope mouth then travel straight to viewer
      const exPos = new Vector3(0, 0.18 + ex * 2.2, envZ - ex * 2.8);
      // At ho=1, position sheet cleanly centered in front of camera at z=8.8 so it fills viewport
      const finalDist = isCompact ? 15.2 : 12.6;
      const hoPos = new Vector3(0, 10.5, 22.0 - finalDist);
      dossierMesh.position.lerpVectors(exPos, hoPos, ho);
      // Tilt from flat on counter (0) -> angled exit (-0.35) -> upright facing camera (+Math.PI/2)
      const tiltOut = ex * 0.38;
      dossierMesh.rotation.set(MathUtils.lerp(tiltOut, Math.PI / 2, ho), MathUtils.lerp(-0.06, 0, ho), 0);
      if (sheetMat) sheetMat.emissiveIntensity = 0.18 + 0.76 * ho;
    }

    renderer.render(scene, camera);
  }

  let ambientFrame = null;

  function tick(now) {
    ambientFrame = null;
    if (!ambience.on || disposed) return;
    const dt = ambience.last ? Math.min(0.05, (now - ambience.last) / 1000) : 0;
    ambience.last = now;
    stepRain(dt);
    stepSteam(now / 1000);
    stepFlash(now);
    stepTea(now);
    render();
    ambientFrame = requestAnimationFrame(tick);
  }

  function cancelAmbientFrame() {
    if (ambientFrame !== null) {
      cancelAnimationFrame(ambientFrame);
      ambientFrame = null;
    }
  }

  function setAmbient(on) {
    if (disposed) return;
    if (Boolean(on) === ambience.on) return;
    ambience.on = Boolean(on);
    ambience.last = 0;
    if (ambience.on) {
      if (!ambience.next) ambience.next = performance.now() + 2800 + Math.random() * 3200;
      ambientFrame = requestAnimationFrame(tick);
    } else {
      cancelAmbientFrame();
      ambience.start = -1;
      resetTea();
      applyFlash(0, -1);
      render();
    }
  }

  function resize() {
    const rect = host.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width));
    height = Math.max(1, Math.round(rect.height));
    isCompact = width <= 720 || height > width * 1.1;
    renderer.setSize(width, height, false);
    camera.aspect = width / height;
    camera.updateProjectionMatrix();
    render();
  }

  for (const r of disposable) if (r.isTexture) renderer.initTexture(r);
  renderer.compile(scene, camera);

  const ro = new ResizeObserver(resize);
  ro.observe(host);
  host.append(element);
  resize();

  element.addEventListener("webglcontextlost", (e) => {
    e.preventDefault();
    host.dispatchEvent(new CustomEvent("booth-context-lost"));
  });

  return {
    element,
    state,
    render,
    setAmbient,
    resetState: () => {
      Object.assign(state, { gaze: 0, reach: 0, push: 0, withdraw: 0, clasp: 0, flap: 0, extract: 0, handoff: 0 });
      resetTea();
      applyFlash(0, -1);
      render();
    },
    flashNow: () => {
      const now = performance.now();
      ambience.next = 0;
      ambience.start = now;
      teaQuake.start = now + 320;
    },
    setFlash: (v, sw = 0.52) => { applyFlash(v, sw); render(); },
    setTeaReaction: (dtMs) => { applyTeaReaction(dtMs); render(); },
    dispose() {
      disposed = true;
      cancelAmbientFrame();
      resetTea();
      ro.disconnect();
      for (const r of disposable) r.dispose();
      renderer.dispose();
      element.remove();
    },
  };
}
