"""Dayı'nın Gece Nöbeti: the opening still of the hero, built in Blender 4.5.

A desk at the end of a night shift, seen from across the papers: Dayı seated
at the far side in profile (flat cap, moustache), leaning towards the lamp;
a tulip tea glass of dark tea on its saucer by his hand; in front, the opened
evidence envelope (../assets/envelope.glb) and the one-line sheet that came
out of it, with a pencil stroke where the visible sentence ends.

The sheet is the public synthetic fixture whitespace-positive.txt
(benchmarks/generate.py, sha256 2341d4ab…cc730): the sentence
"An original synthetic observation." followed by spaces and tabs. The
pencil stroke stands at column 34, the boundary after the full stop. The
whitespace is not drawn; the realtime scene shows it once inspection starts.

Usage (from the repository root):
    blender -b --factory-startup -noaudio --python-exit-code 1 \
      --python site/authoring/night_watch.py -- OUT [--samples N] [--variant desktop|mobile|both]

Writes OUT/night-desk-<variant>.png and OUT/night-desk-<variant>.json, the
latter holding the normalized image position of the stroke's top end, for
placing the margin note in the page's annotation layer.
"""

import json
import math
import sys
from pathlib import Path

import bpy
import bmesh
from bpy_extras.object_utils import world_to_camera_view
from mathutils import Matrix, Vector

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
FONT = Path.home() / ".local/share/fonts/JetBrainsMonoNerdFontMono-Regular.ttf"
INCH = 0.0254

SENTENCE = "An original synthetic observation."
# Listing geometry shared with ../specimen-3d.js (inches).
PAGE = (14.875, 11.0)
CELL = 0.1
LEFT = (PAGE[0] - 132 * CELL) / 2
ROW = 2.0
HEADER = 1.0
LINE = 1 / 6

DESK_TOP = 0.75


def args():
    argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    out = Path(argv[0]) if argv else Path("/tmp/night-watch")
    samples = int(argv[argv.index("--samples") + 1]) if "--samples" in argv else 256
    variant = argv[argv.index("--variant") + 1] if "--variant" in argv else "both"
    return out, samples, variant


def reset(samples):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    scene.render.engine = "CYCLES"
    prefs = bpy.context.preferences.addons["cycles"].preferences
    try:
        prefs.compute_device_type = "OPTIX"
        prefs.get_devices()
        for device in prefs.devices:
            device.use = device.type == "OPTIX"
        scene.cycles.device = "GPU"
    except TypeError:
        scene.cycles.device = "CPU"
    scene.cycles.samples = samples
    scene.cycles.use_denoising = True
    scene.cycles.max_bounces = 8
    scene.cycles.transmission_bounces = 8
    scene.cycles.volume_bounces = 2
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.look = "AgX - Medium High Contrast"
    scene.render.film_transparent = False
    world = bpy.data.worlds.new("night")
    world.use_nodes = True
    world.node_tree.nodes["Background"].inputs[0].default_value = (0.004, 0.006, 0.010, 1)
    world.node_tree.nodes["Background"].inputs[1].default_value = 1.0
    scene.world = world
    return scene


def material(name, color, roughness=0.6, **extra):
    mat = bpy.data.materials.new(name)
    mat.use_nodes = True
    bsdf = next(n for n in mat.node_tree.nodes if n.type == "BSDF_PRINCIPLED")
    bsdf.inputs["Base Color"].default_value = (*color, 1)
    bsdf.inputs["Roughness"].default_value = roughness
    for key, value in extra.items():
        bsdf.inputs[key].default_value = value
    return mat


def add_mesh(name, verts, faces, mat=None):
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata(verts, [], faces)
    mesh.update()
    obj = bpy.data.objects.new(name, mesh)
    bpy.context.scene.collection.objects.link(obj)
    if mat:
        obj.data.materials.append(mat)
    return obj


def lathe(name, profile, mat, steps=96):
    """Revolve (radius, height) points around Z."""
    verts, faces = [], []
    for step in range(steps):
        angle = 2 * math.pi * step / steps
        for r, z in profile:
            verts.append((r * math.cos(angle), r * math.sin(angle), z))
    n = len(profile)
    for step in range(steps):
        a, b = step * n, ((step + 1) % steps) * n
        for i in range(n - 1):
            faces.append((a + i, b + i, b + i + 1, a + i + 1))
    obj = add_mesh(name, verts, faces, mat)
    for poly in obj.data.polygons:
        poly.use_smooth = True
    return obj


def smooth(points, steps=6, keep=()):
    """Closed Catmull-Rom resampling; indices in keep stay sharp corners."""
    out = []
    n = len(points)
    for i in range(n):
        p0, p1, p2, p3 = (Vector(points[(i + k) % n]) for k in (-1, 0, 1, 2))
        if i in keep or (i + 1) % n in keep:
            out.append(tuple(p1))
            continue
        for step in range(steps):
            t = step / steps
            point = 0.5 * ((2 * p1) + (-p0 + p2) * t + (2 * p0 - 5 * p1 + 4 * p2 - p3) * t * t + (-p0 + 3 * p1 - 3 * p2 + p3) * t ** 3)
            out.append((point.x, point.y))
    return out


def extrude_outline(name, points, depth, mat, bevel=0.006):
    """A planar outline in (u forward, v up), extruded along Y by depth."""
    bm = bmesh.new()
    front = [bm.verts.new((u, -depth / 2, v)) for u, v in points]
    face = bm.faces.new(front)
    bmesh.ops.recalc_face_normals(bm, faces=[face])
    result = bmesh.ops.extrude_face_region(bm, geom=[face])
    moved = [e for e in result["geom"] if isinstance(e, bmesh.types.BMVert)]
    bmesh.ops.translate(bm, verts=moved, vec=(0, depth, 0))
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces[:])
    mesh = bpy.data.meshes.new(name)
    bm.to_mesh(mesh)
    bm.free()
    obj = bpy.data.objects.new(name, mesh)
    bpy.context.scene.collection.objects.link(obj)
    obj.data.materials.append(mat)
    modifier = obj.modifiers.new("bevel", "BEVEL")
    modifier.width = bevel
    modifier.segments = 3
    modifier.limit_method = "ANGLE"
    modifier.angle_limit = math.radians(50)
    for poly in obj.data.polygons:
        poly.use_smooth = abs(poly.normal.y) < 0.9
    return obj


def room():
    wall = material("wall", (0.085, 0.07, 0.058), 0.9)
    add_mesh("wall", [(-3, 0.95, 0), (3, 0.95, 0), (3, 0.95, 3), (-3, 0.95, 3)], [(0, 1, 2, 3)], wall)
    floor = material("floor", (0.03, 0.025, 0.02), 0.8)
    add_mesh("floor", [(-3, -3, 0), (3, -3, 0), (3, 3, 0), (-3, 3, 0)], [(0, 1, 2, 3)], floor)
    # A night window behind Dayı: the city's cool glow outlines his profile.
    glow = bpy.data.materials.new("window")
    glow.use_nodes = True
    nodes, links = glow.node_tree.nodes, glow.node_tree.links
    out = next(n for n in nodes if n.type == "OUTPUT_MATERIAL")
    for n in [n for n in nodes if n.type == "BSDF_PRINCIPLED"]:
        nodes.remove(n)
    emission = nodes.new("ShaderNodeEmission")
    ramp = nodes.new("ShaderNodeValToRGB")
    coord = nodes.new("ShaderNodeTexCoord")
    sep = nodes.new("ShaderNodeSeparateXYZ")
    links.new(coord.outputs["UV"], sep.inputs[0])
    links.new(sep.outputs["Y"], ramp.inputs["Fac"])
    ramp.color_ramp.elements[0].color = (0.05, 0.09, 0.16, 1)
    ramp.color_ramp.elements[1].color = (0.13, 0.19, 0.30, 1)
    links.new(ramp.outputs["Color"], emission.inputs["Color"])
    emission.inputs["Strength"].default_value = 1.6
    links.new(emission.outputs[0], out.inputs["Surface"])
    pane = add_mesh("window", [(-1.10, 0.94, 0.80), (-0.12, 0.94, 0.80), (-0.12, 0.94, 1.70), (-1.10, 0.94, 1.70)], [(0, 1, 2, 3)], glow)
    uv = pane.data.uv_layers.new()
    for loop, value in zip(uv.data, [(0, 0), (1, 0), (1, 1), (0, 1)]):
        loop.uv = value
    frame = material("frame", (0.012, 0.012, 0.014), 0.7)
    for x0, x1, z0, z1 in [(-1.11, -0.11, 0.78, 0.82), (-1.11, -0.11, 1.68, 1.72), (-1.11, -1.07, 0.78, 1.72),
                           (-0.15, -0.11, 0.78, 1.72), (-0.82, -0.79, 0.78, 1.72), (-1.11, -0.11, 1.40, 1.43)]:
        add_mesh("mullion", [(x0, 0.93, z0), (x1, 0.93, z0), (x1, 0.93, z1), (x0, 0.93, z1)], [(0, 1, 2, 3)], frame)


def desk():
    wood = bpy.data.materials.new("walnut")
    wood.use_nodes = True
    nodes, links = wood.node_tree.nodes, wood.node_tree.links
    bsdf = next(n for n in nodes if n.type == "BSDF_PRINCIPLED")
    wave = nodes.new("ShaderNodeTexWave")
    wave.wave_type = "BANDS"
    wave.bands_direction = "X"
    wave.inputs["Scale"].default_value = 3.2
    wave.inputs["Distortion"].default_value = 7.0
    wave.inputs["Detail"].default_value = 4.0
    ramp = nodes.new("ShaderNodeValToRGB")
    ramp.color_ramp.elements[0].color = (0.055, 0.028, 0.014, 1)
    ramp.color_ramp.elements[1].color = (0.12, 0.065, 0.032, 1)
    links.new(wave.outputs["Fac"], ramp.inputs["Fac"])
    links.new(ramp.outputs["Color"], bsdf.inputs["Base Color"])
    bsdf.inputs["Roughness"].default_value = 0.42
    bpy.ops.mesh.primitive_cube_add(size=1, location=(0, 0, DESK_TOP - 0.02))
    top = bpy.context.active_object
    top.scale = (1.7, 1.1, 0.04)
    top.data.materials.append(wood)


def dayi():
    """Seated profile facing +x, leaning towards the lamp and the papers."""
    cloth = material("coat", (0.004, 0.004, 0.005), 0.92)
    skin = material("shadowed", (0.007, 0.005, 0.004), 0.7)
    hip = Vector((-0.58, 0.38, 0.47))
    lean = 0.16
    body = [(-0.16, -0.10), (-0.17, 0.20), (-0.15, 0.42), (-0.10, 0.55), (-0.03, 0.61), (0.05, 0.61),
            (0.10, 0.56), (0.14, 0.46), (0.17, 0.37), (0.36, 0.315), (0.43, 0.308), (0.47, 0.29),
            (0.45, 0.272), (0.30, 0.268), (0.02, 0.268), (0.05, 0.12), (0.10, -0.10)]
    # Shear the torso forward above the desk; the forearm stays on the desk.
    body = [(u + (v - 0.27) * lean * 1.4 if v > 0.3 else u, v) for u, v in body]
    torso = extrude_outline("dayi-body", smooth(body, 5), 0.40, cloth, 0.01)
    torso.location = hip
    head = [(-0.055, 0.00), (-0.060, 0.07), (-0.085, 0.12), (-0.088, 0.17), (-0.070, 0.215), (-0.020, 0.235),
            (0.050, 0.232), (0.095, 0.215), (0.150, 0.193), (0.148, 0.183), (0.085, 0.185), (0.088, 0.170),
            (0.095, 0.150), (0.090, 0.140), (0.100, 0.125), (0.130, 0.094), (0.108, 0.085), (0.113, 0.078),
            (0.122, 0.064), (0.104, 0.059), (0.100, 0.051), (0.105, 0.040), (0.098, 0.021), (0.070, 0.014),
            (0.050, -0.006), (0.046, -0.040), (-0.055, -0.040)]
    # He looks down at the sheet: the head tips forward around the neck.
    tip = 0.32
    head = [(u * math.cos(tip) + v * math.sin(tip), -u * math.sin(tip) + v * math.cos(tip)) for u, v in head]
    neck = (0.02 + (0.61 - 0.27) * lean * 1.4, 0.58)
    head = [(u + neck[0], v + neck[1]) for u, v in head]
    # Sharp where the cap's brim and the nose tip meet the air.
    skull = extrude_outline("dayi-head", smooth(head, 6, keep=(8, 9)), 0.17, skin, 0.004)
    skull.location = hip
    return [torso, skull]


def tea():
    """İnce belli bardak on its saucer, half a step from Dayı's hand."""
    spot = Vector((-0.12, 0.09, DESK_TOP))
    glass = material("glass", (1, 1, 1), 0.02, **{"Transmission Weight": 1.0, "IOR": 1.5})
    outer = [(0.0, 0.0), (0.021, 0.0), (0.023, 0.004), (0.020, 0.012), (0.0175, 0.030), (0.0165, 0.042),
             (0.0185, 0.056), (0.0235, 0.074), (0.0265, 0.090), (0.0272, 0.100)]
    inner = [(r - 0.0013, z) for r, z in reversed(outer[2:])] + [(0.0, 0.006)]
    profile = outer + [(0.0262, 0.1003)] + inner
    body = lathe("tea-glass", profile, glass)
    body.location = spot + Vector((0, 0, 0.012))
    # Dark brewed tea, filled to just below the tulip's lip.
    liquid = bpy.data.materials.new("tea")
    liquid.use_nodes = True
    nodes, links = liquid.node_tree.nodes, liquid.node_tree.links
    bsdf = next(n for n in nodes if n.type == "BSDF_PRINCIPLED")
    bsdf.inputs["Base Color"].default_value = (0.55, 0.12, 0.02, 1)
    bsdf.inputs["Transmission Weight"].default_value = 1.0
    bsdf.inputs["Roughness"].default_value = 0.03
    bsdf.inputs["IOR"].default_value = 1.33
    volume = nodes.new("ShaderNodeVolumeAbsorption")
    volume.inputs["Color"].default_value = (0.62, 0.16, 0.03, 1)
    volume.inputs["Density"].default_value = 70.0
    out = next(n for n in nodes if n.type == "OUTPUT_MATERIAL")
    links.new(volume.outputs[0], out.inputs["Volume"])
    level = 0.082
    tea_profile = [(0.0, 0.0072)] + [(max(0.0, r - 0.0016), z) for r, z in outer[2:] if z <= level] + [(0.0244, level), (0.0, level)]
    drink = lathe("tea", tea_profile, liquid)
    drink.location = body.location
    porcelain = material("saucer", (0.86, 0.84, 0.80), 0.25)
    saucer = lathe("saucer", [(0.0, 0.0), (0.032, 0.0), (0.036, 0.004), (0.050, 0.008), (0.058, 0.013),
                              (0.060, 0.014), (0.057, 0.012), (0.046, 0.010), (0.024, 0.0105), (0.0, 0.0105)], porcelain)
    saucer.location = spot + Vector((0, 0, 0.0015))
    gold = material("rim", (0.75, 0.52, 0.18), 0.3, **{"Metallic": 1.0})
    rim = lathe("saucer-rim", [(0.0585, 0.0138), (0.0601, 0.0142), (0.0592, 0.0130)], gold)
    rim.location = saucer.location


def lamp():
    brass = material("lamp", (0.03, 0.06, 0.045), 0.35, **{"Metallic": 0.6})
    base = lathe("lamp-base", [(0.0, 0.0), (0.075, 0.0), (0.075, 0.016), (0.02, 0.03), (0.0, 0.03)], brass)
    base.location = (0.50, 0.40, DESK_TOP)
    joint = Vector((0.46, 0.36, DESK_TOP + 0.40))
    shade_at = Vector((0.30, 0.18, DESK_TOP + 0.38))
    for a, b in [(Vector(base.location) + Vector((0, 0, 0.03)), joint), (joint, shade_at + Vector((0.03, 0.03, 0.06)))]:
        mid, span = (a + b) / 2, b - a
        bpy.ops.mesh.primitive_cylinder_add(radius=0.007, depth=span.length, location=mid)
        rod = bpy.context.active_object
        rod.rotation_euler = span.to_track_quat("Z", "Y").to_euler()
        rod.data.materials.append(brass)
    shade = lathe("lamp-shade", [(0.012, 0.11), (0.03, 0.10), (0.08, 0.035), (0.095, 0.0), (0.092, 0.0), (0.077, 0.034), (0.028, 0.096)], brass)
    shade.location = shade_at
    shade.rotation_euler = (0.38, -0.30, 0)
    bulb = bpy.data.materials.new("bulb")
    bulb.use_nodes = True
    nodes = bulb.node_tree.nodes
    for n in [n for n in nodes if n.type == "BSDF_PRINCIPLED"]:
        nodes.remove(n)
    emission = nodes.new("ShaderNodeEmission")
    emission.inputs["Color"].default_value = (1.0, 0.72, 0.42, 1)
    emission.inputs["Strength"].default_value = 30
    bulb.node_tree.links.new(emission.outputs[0], next(n for n in nodes if n.type == "OUTPUT_MATERIAL").inputs["Surface"])
    bpy.ops.mesh.primitive_uv_sphere_add(radius=0.022, location=shade.location + Vector((0.0, -0.01, 0.02)))
    bpy.context.active_object.data.materials.append(bulb)
    light = bpy.data.lights.new("lamp-light", "SPOT")
    light.energy = 55
    light.color = (1.0, 0.74, 0.47)
    light.spot_size = math.radians(76)
    light.spot_blend = 0.55
    light.shadow_soft_size = 0.035
    obj = bpy.data.objects.new("lamp-light", light)
    bpy.context.scene.collection.objects.link(obj)
    obj.location = shade.location + Vector((0.0, -0.01, 0.015))
    aim = Vector((0.0, -0.06, DESK_TOP)) - obj.location
    obj.rotation_euler = aim.to_track_quat("-Z", "Y").to_euler()
    # Warm spill on the wall, as the lamp's back reflects off the plaster.
    spill = bpy.data.lights.new("spill", "AREA")
    spill.energy = 6
    spill.size = 0.9
    spill.color = (1.0, 0.7, 0.45)
    spill_obj = bpy.data.objects.new("spill", spill)
    bpy.context.scene.collection.objects.link(spill_obj)
    spill_obj.location = (0.45, 0.55, 1.35)
    spill_obj.rotation_euler = (math.radians(-80), 0, 0)
    return [obj, spill_obj]


def envelope():
    bpy.ops.import_scene.gltf(filepath=str(ASSETS / "envelope.glb"))
    parts = [o for o in bpy.context.selected_objects if o.type == "MESH"]
    manila = bpy.data.materials.new("manila")
    manila.use_nodes = True
    nodes, links = manila.node_tree.nodes, manila.node_tree.links
    bsdf = next(n for n in nodes if n.type == "BSDF_PRINCIPLED")
    image = nodes.new("ShaderNodeTexImage")
    image.image = bpy.data.images.load(str(ASSETS / "envelope-fibres.webp"))
    image.projection = "BOX"
    coord = nodes.new("ShaderNodeTexCoord")
    mapping = nodes.new("ShaderNodeMapping")
    mapping.inputs["Scale"].default_value = (0.25, 0.25, 0.25)
    links.new(coord.outputs["Object"], mapping.inputs["Vector"])
    links.new(mapping.outputs["Vector"], image.inputs["Vector"])
    tint = nodes.new("ShaderNodeMixRGB")
    tint.blend_type = "MULTIPLY"
    tint.inputs["Fac"].default_value = 1.0
    tint.inputs["Color2"].default_value = (0.78, 0.6, 0.36, 1)
    links.new(image.outputs["Color"], tint.inputs["Color1"])
    links.new(tint.outputs["Color"], bsdf.inputs["Base Color"])
    bsdf.inputs["Roughness"].default_value = 0.86
    bsdf.inputs["Base Color"].default_value = (0.5, 0.38, 0.22, 1)
    root = bpy.data.objects.new("envelope", None)
    bpy.context.scene.collection.objects.link(root)
    for part in parts:
        part.data.materials.clear()
        part.data.materials.append(manila)
        part.parent = root
    root.scale = (INCH, INCH, INCH)
    root.location = (0.13, 0.13, DESK_TOP + 0.0005)
    root.rotation_euler = (0, 0, math.radians(-9))
    bpy.context.view_layer.update()
    flap = next(p for p in parts if p.name.startswith("flap"))
    body = next(p for p in parts if p.name.startswith("body"))
    centre = sum((body.matrix_world @ v.co for v in body.data.vertices), Vector()) / len(body.data.vertices)
    flap_points = [flap.matrix_world @ v.co for v in flap.data.vertices]
    flap_centre = sum(flap_points, Vector()) / len(flap_points)
    outward = (flap_centre - centre)
    outward.z = 0
    outward.normalize()
    tip = max(flap_points, key=lambda v: (v - centre).dot(outward))
    crease = min(flap_points, key=lambda v: (v - centre).dot(outward))
    pivot = flap_centre + outward * (crease - flap_centre).dot(outward)
    axis = outward.cross(Vector((0, 0, 1))).normalized()
    lift = Matrix.Translation(pivot) @ Matrix.Rotation(math.radians(72), 4, axis) @ Matrix.Translation(-pivot)
    inward = -outward
    wax = material("seal", (0.03, 0.17, 0.14), 0.35)
    for side, offset in ((1, 0.004), (-1, -0.004)):
        bpy.ops.mesh.primitive_cylinder_add(vertices=48, radius=0.42 * INCH, depth=0.0016)
        half = bpy.context.active_object
        half.data.materials.append(wax)
        bm = bmesh.new()
        bm.from_mesh(half.data)
        bmesh.ops.bisect_plane(bm, geom=bm.verts[:] + bm.edges[:] + bm.faces[:], plane_co=(0, 0, 0), plane_no=(side, 0, 0), clear_inner=True)
        bm.to_mesh(half.data)
        bm.free()
        # One half stays on the flap's apex, the other on the body where
        # the apex lay while the envelope was sealed.
        reach = (tip - crease).dot(outward) - 0.6 * INCH
        where = tip + inward * 0.6 * INCH if side > 0 else crease + inward * reach
        half.location = where + Vector((0, 0, 0.0012)) + axis * offset
        half.rotation_euler = (0, 0, math.atan2(inward.y, inward.x) + (math.pi if side < 0 else 0) + math.radians(8 * side))
        if side > 0:
            half.matrix_world = lift @ half.matrix_world
    flap.matrix_world = lift @ flap.matrix_world


def sheet():
    """The listing sheet, out of the envelope, top edge away from the viewer."""
    paper = bpy.data.materials.new("paper")
    paper.use_nodes = True
    nodes, links = paper.node_tree.nodes, paper.node_tree.links
    bsdf = next(n for n in nodes if n.type == "BSDF_PRINCIPLED")
    bsdf.inputs["Base Color"].default_value = (0.90, 0.86, 0.76, 1)
    bsdf.inputs["Roughness"].default_value = 0.8
    w, h = PAGE[0] * INCH, PAGE[1] * INCH
    root = bpy.data.objects.new("sheet", None)
    bpy.context.scene.collection.objects.link(root)
    root.location = (0.04, -0.17, DESK_TOP + 0.0012)
    root.rotation_euler = (0, 0, math.radians(5))
    # Page coordinates: x right, z down the page from the top edge (inches),
    # mapped to the root's local x and -y.
    def at(x, z, lift=0.0):
        return (x * INCH - w / 2, h / 2 - z * INCH, lift)
    page = add_mesh("page", [at(0, 0), at(PAGE[0], 0), at(PAGE[0], PAGE[1]), at(0, PAGE[1])], [(0, 3, 2, 1)], paper)
    page.parent = root
    holes = material("holes", (0.05, 0.04, 0.035), 0.9)
    for side in (0.25, PAGE[0] - 0.25):
        for index in range(22):
            bpy.ops.mesh.primitive_circle_add(vertices=16, radius=0.078 * INCH, fill_type="NGON", location=at(side, 0.25 + index * 0.5, 0.0002))
            hole = bpy.context.active_object
            hole.data.materials.append(holes)
            hole.parent = root
    ink = material("ink", (0.035, 0.05, 0.05), 0.7)
    font = bpy.data.fonts.load(str(FONT))
    em = CELL / 0.6 * INCH

    def text(body, x, z, size=1.0, alpha=1.0):
        curve = bpy.data.curves.new("text", "FONT")
        curve.body = body
        curve.font = font
        curve.size = em * size
        obj = bpy.data.objects.new("text", curve)
        bpy.context.scene.collection.objects.link(obj)
        obj.data.materials.append(ink)
        obj.parent = root
        obj.location = at(x, z, 0.0003)
        return obj

    text("whitespace-positive.txt", LEFT, HEADER, 1.0)
    text("243 B   sha256 2341d4ab…a946cc730", LEFT, HEADER + LINE * 1.15, 0.78)
    for column, character in enumerate(SENTENCE):
        text(character, LEFT + column * CELL + 0.012, ROW + 0.035, 1.0)
    # Dayı's pencil stroke: where the visible sentence ends (column 34).
    graphite = material("graphite", (0.06, 0.06, 0.065), 0.38, **{"Metallic": 0.35})
    x = LEFT + len(SENTENCE) * CELL + 0.02
    top, bottom = ROW - 0.78, ROW + 0.46
    stroke = []
    for i in range(13):
        t = i / 12
        z = top + (bottom - top) * t
        wobble = 0.012 * math.sin(t * 5.1) + 0.006 * t
        stroke.append((x + wobble, z))
    verts = []
    for sx, sz in stroke:
        verts.append(at(sx - 0.042, sz, 0.0004))
        verts.append(at(sx + 0.042, sz, 0.0004))
    faces = [(2 * i, 2 * i + 1, 2 * i + 3, 2 * i + 2) for i in range(len(stroke) - 1)]
    mark = add_mesh("pencil-stroke", verts, faces, graphite)
    mark.parent = root
    # The pencil itself, put down beside the sheet.
    wood = material("pencil", (0.62, 0.34, 0.06), 0.5)
    bpy.ops.mesh.primitive_cylinder_add(vertices=6, radius=0.0036, depth=0.16)
    pencil = bpy.context.active_object
    pencil.data.materials.append(wood)
    pencil.parent = root
    pencil.location = at(PAGE[0] * 0.62, PAGE[1] * 0.34, 0.0036)
    pencil.rotation_euler = (math.radians(90), 0, math.radians(58))
    bpy.ops.mesh.primitive_cone_add(vertices=6, radius1=0.0036, depth=0.018)
    point = bpy.context.active_object
    point.data.materials.append(material("lead", (0.15, 0.12, 0.09), 0.5))
    point.parent = pencil
    point.location = (0, 0, 0.089)
    return root, at(x, top, 0.0004)


def camera(variant):
    cam = bpy.data.cameras.new(variant)
    obj = bpy.data.objects.new(variant, cam)
    bpy.context.scene.collection.objects.link(obj)
    if variant == "desktop":
        cam.lens = 27
        obj.location = (0.04, -0.62, 1.12)
        aim = Vector((-0.10, 0.16, 0.89))
        size = (1600, 1200)
    else:
        # Mobile: a tighter square on the profile, the glass and the line.
        cam.lens = 27
        obj.location = (-0.08, -0.54, 1.12)
        aim = Vector((-0.16, 0.16, 0.905))
        size = (1080, 864)
    cam.sensor_width = 36
    cam.dof.use_dof = True
    cam.dof.aperture_fstop = 4.0
    obj.rotation_euler = (aim - obj.location).to_track_quat("-Z", "Y").to_euler()
    return obj, size


def main():
    out, samples, variant = args()
    out.mkdir(parents=True, exist_ok=True)
    variants = ["desktop", "mobile"] if variant == "both" else [variant]
    for name in variants:
        scene = reset(samples)
        room()
        desk()
        figure = dayi()
        tea()
        lights = lamp()
        shadowed = bpy.data.collections.new("dayi")
        for part in figure:
            shadowed.objects.link(part)
        for light in lights:
            light.light_linking.receiver_collection = shadowed
        # Only exclusions in the set: everything else stays lit.
        for entry in shadowed.collection_objects:
            entry.light_linking.link_state = "EXCLUDE"
        envelope()
        root, stroke_top = sheet()
        cam, size = camera(name)
        scene.camera = cam
        cam.data.dof.focus_object = root
        scene.render.resolution_x, scene.render.resolution_y = size
        scene.render.resolution_percentage = 100
        scene.render.image_settings.file_format = "PNG"
        scene.render.filepath = str(out / f"night-desk-{name}.png")
        bpy.context.view_layer.update()
        world = root.matrix_world @ Vector(stroke_top)
        ndc = world_to_camera_view(scene, cam, world)
        (out / f"night-desk-{name}.json").write_text(json.dumps({"stroke_top": [round(ndc.x, 4), round(1 - ndc.y, 4)]}))
        bpy.ops.render.render(write_still=True)


main()
