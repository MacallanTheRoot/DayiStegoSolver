"""Author the evidence envelope used by ../specimen-3d.js.

Run with Blender 4.5 LTS (see README.md in this directory):

    blender -b --factory-startup -noaudio --python site/authoring/envelope_build.py -- OUTPUT_DIR

It writes envelope.glb (body, window film and flap outline) and
envelope-fibres.png, a seamless manila fibre tile rendered with Cycles.

Blender units are inches. Runtime x maps to Blender x, runtime z (towards
the viewer) to Blender -y and runtime y (up) to Blender z; the glTF exporter
converts Blender's z-up axes to the runtime's y-up axes. The envelope's
local origin is the middle of its mouth: the body extends away from the
viewer (runtime z < 0) and the flap outline is stored open, lying towards
the viewer (runtime z > 0) from its crease at z = 0. The runtime folds the
flap around that crease.
"""

import sys
from pathlib import Path

import bpy
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from specimen_bake import ortho_camera, periodic_noise, save_gray  # noqa: E402

WIDTH, DEPTH = 15.5, 11.9          # outer size; the 14.875 x 11 in sheet fits inside
SHOULDER = 0.32                    # the top panel tapers down over this distance
TOP, EDGE, FLOOR = 0.030, 0.004, 0.002
FLAP = {"width": WIDTH - 0.12, "tip": 9.6, "depth": 4.4, "bulge": 0.25}
CREASE = 0.0503                    # arc length of the folded crease (radius 0.016 in)
# The window shows the top of the sheet inside: its sprocket holes, file name
# and first printed line.
WINDOW = (-7.25, -2.55, -11.2, -9.25)  # x0, x1, z0, z1 in runtime coordinates
FIBRE_SIZE = 512


def smooth(t):
    t = min(1.0, max(0.0, t))
    return t * t * (3 - 2 * t)


def top_height(x, z):
    side = WIDTH / 2 - abs(x)
    far = z + DEPTH
    return EDGE + (TOP - EDGE) * smooth(side / SHOULDER) * smooth(far / SHOULDER)


def lines(start, end, step, extra, fine_ends):
    values = set()
    count = max(1, round((end - start) / step))
    values.update(start + (end - start) * i / count for i in range(count + 1))
    for edge, direction in fine_ends:
        values.update(edge + direction * SHOULDER * i / 8 for i in range(9))
    values.update(extra)
    return sorted(round(v, 5) for v in values if start - 1e-6 <= v <= end + 1e-6)


def add_object(name, vertices, faces, uvs):
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(vertices, [], faces)
    layer = mesh.uv_layers.new(name="UVMap")
    for polygon in mesh.polygons:
        for loop in polygon.loop_indices:
            layer.data[loop].uv = uvs[mesh.loops[loop].vertex_index]
    mesh.update()
    for polygon in mesh.polygons:
        polygon.use_smooth = True
    obj = bpy.data.objects.new(name, mesh)
    bpy.context.scene.collection.objects.link(obj)
    return obj


def to_blender(x, y, z):
    return (x, -z, y)


def body():
    x0, x1, z0, z1 = WINDOW
    xs = lines(-WIDTH / 2, WIDTH / 2, 1.0, (x0, x1), ((-WIDTH / 2, 1), (WIDTH / 2, -1)))
    zs = lines(-DEPTH, 0.0, 1.0, (z0, z1), ((-DEPTH, 1),))
    vertices, faces, uvs = [], [], []
    index = {}
    # Top panel, with the window cut out. UVs use the lower half of the atlas.
    for j, z in enumerate(zs):
        for i, x in enumerate(xs):
            index[i, j] = len(vertices)
            vertices.append(to_blender(x, top_height(x, z), z))
            uvs.append(((x + WIDTH / 2) / WIDTH, 0.5 * (z + DEPTH) / DEPTH))
    for j in range(len(zs) - 1):
        for i in range(len(xs) - 1):
            cx, cz = (xs[i] + xs[i + 1]) / 2, (zs[j] + zs[j + 1]) / 2
            if x0 < cx < x1 and z0 < cz < z1:
                continue
            faces.append((index[i, j], index[i, j + 1], index[i + 1, j + 1], index[i + 1, j]))
    # Floor panel: the inside of the envelope, seen through the window and
    # the mouth. UVs use the upper half of the atlas.
    base = len(vertices)
    floor_x = lines(-WIDTH / 2, WIDTH / 2, 2.0, (), ())
    floor_z = lines(-DEPTH, 0.0, 2.0, (), ())
    for z in floor_z:
        for x in floor_x:
            vertices.append(to_blender(x, FLOOR, z))
            uvs.append(((x + WIDTH / 2) / WIDTH, 0.5 + 0.5 * (z + DEPTH) / DEPTH))
    row = len(floor_x)
    for j in range(len(floor_z) - 1):
        for i in range(row - 1):
            a = base + j * row + i
            faces.append((a, a + row, a + row + 1, a + 1))
    return add_object("body", vertices, faces, uvs)


def film():
    x0, x1, z0, z1 = WINDOW
    pad = 0.08
    y = TOP - 0.0015
    corners = [(x0 - pad, z0 - pad), (x0 - pad, z1 + pad), (x1 + pad, z1 + pad), (x1 + pad, z0 - pad)]
    vertices = [to_blender(x, y, z) for x, z in corners]
    uvs = [((x - x0) / (x1 - x0), (z - z0) / (z1 - z0)) for x, z in corners]
    return add_object("film", vertices, [(0, 1, 2, 3)], uvs)


def flap():
    """Flap outline, stored open: s runs from the crease (0) to the tip."""
    width, tip, depth, bulge = FLAP["width"], FLAP["tip"], FLAP["depth"], FLAP["bulge"]
    columns = 24
    # Dense rows across the crease so the fold stays round when closed.
    rows = [CREASE * i / 6 for i in range(7)]
    rows += [CREASE + (1 - CREASE / depth) * depth * (k / 12) ** 1.15 for k in range(1, 13)]
    fractions = [s / depth for s in rows]
    vertices, uvs, faces = [], [], []
    for b in fractions:
        for i in range(columns + 1):
            a = -1 + 2 * i / columns
            reach = depth + bulge * (1 - a * a)
            s = b * reach if b * depth > CREASE else b * depth
            half = width / 2 - (width - tip) / 2 * min(1.0, s / depth) ** 1.6
            x = a * half
            vertices.append(to_blender(x, 0.0, s))
            uvs.append(((x + WIDTH / 2) / WIDTH, s / (depth + bulge)))
    row = columns + 1
    for j in range(len(fractions) - 1):
        for i in range(columns):
            a = j * row + i
            faces.append((a, a + row, a + row + 1, a + 1))
    return add_object("flap", vertices, faces, uvs)


def clear():
    for obj in list(bpy.data.objects):
        bpy.data.objects.remove(obj)
    for collection in (bpy.data.meshes, bpy.data.materials, bpy.data.images, bpy.data.lights, bpy.data.cameras):
        for block in list(collection):
            collection.remove(block)


def bake_fibres(out, parts):
    """Seamless manila fibre tile, rendered from 4D noise on a torus."""
    scene = bpy.context.scene
    for part in parts:
        part.hide_render = True
    scene.render.engine = "CYCLES"
    scene.cycles.device = "CPU"
    scene.cycles.samples = 16
    scene.cycles.use_denoising = False
    scene.cycles.filter_width = 0.01  # no filtering across the tile edge
    scene.render.film_transparent = False
    scene.view_settings.view_transform = "Standard"
    scene.render.resolution_x = scene.render.resolution_y = FIBRE_SIZE
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGB"
    bpy.ops.mesh.primitive_plane_add(size=1, location=(0, 0, 0))
    plane = bpy.context.object
    material = bpy.data.materials.new("fibres")
    material.use_nodes = True
    nodes, links = material.node_tree.nodes, material.node_tree.links
    nodes.clear()
    output = nodes.new("ShaderNodeOutputMaterial")
    emission = nodes.new("ShaderNodeEmission")
    coordinate = nodes.new("ShaderNodeTexCoord")
    # Long fibres in red, sparse flecks in green; combined below.
    fibres = periodic_noise(nodes, links, coordinate, 0.22, 2.6, 6.0, 8.0)
    flecks = periodic_noise(nodes, links, coordinate, 1.6, 1.6, 64.0, 0.0)
    colour = nodes.new("ShaderNodeCombineColor")
    links.new(fibres.outputs["Fac"], colour.inputs[0])
    links.new(flecks.outputs["Fac"], colour.inputs[1])
    links.new(colour.outputs["Color"], emission.inputs["Color"])
    links.new(emission.outputs["Emission"], output.inputs["Surface"])
    plane.data.materials.append(material)
    ortho_camera(scene, (0, 0), 1.0, height=2.0)
    path = out / "fibre-render.png"
    scene.render.filepath = str(path)
    bpy.ops.render.render(write_still=True)
    image = bpy.data.images.load(str(path))
    pixels = np.array(image.pixels[:], dtype=np.float32).reshape(FIBRE_SIZE, FIBRE_SIZE, 4)
    fibre = pixels[..., 0]
    low, high = np.percentile(fibre, (1, 99))
    fibre = np.clip((fibre - low) / (high - low), 0, 1)
    fleck = np.clip((pixels[..., 1] - np.percentile(pixels[..., 1], 99.2)) * 40, 0, 1)
    save_gray(np.clip(0.84 + 0.16 * fibre - 0.22 * fleck, 0, 1), out / "envelope-fibres.png")
    for obj in (plane, scene.camera):
        bpy.data.objects.remove(obj)
    for part in parts:
        part.hide_render = False


def export(path):
    bpy.ops.export_scene.gltf(
        filepath=str(path), export_format="GLB", export_yup=True, export_apply=True,
        export_texcoords=True, export_normals=True, export_materials="NONE",
        export_animations=False, export_cameras=False, export_lights=False,
    )


def build(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    clear()
    parts = [body(), film(), flap()]
    bake_fibres(out, parts)
    export(out / "envelope.glb")
    return parts


if __name__ == "__main__" and "--" in sys.argv:
    build(sys.argv[sys.argv.index("--") + 1])
