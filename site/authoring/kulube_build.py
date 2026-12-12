"""Denetim Kulübesi: the hero's booth, its keeper and the night outside.

Builds, in Blender 4.5 LTS, the parts the realtime scene (../specimen-3d.js)
places around the existing envelope and sheet:

- the booth: counter, posts, beam with its sign board, back wall, shelves,
  radio, tile and the two red scalloped awnings;
- Dayı, seated behind the counter with his arms crossed: wide trench-coat
  collar, grey side-swept hair, dark aviators with separate lens meshes and
  a pala moustache whose ends curl up;
- the desk lamp and the tulip tea glass on its saucer.

Units are inches, as in the runtime scene: Blender x is three's x, Blender
-y is three's z (towards the viewer), Blender z is three's y (up). The
counter top is at height 0, where the envelope rests. Every part is one
mesh with one material slot and a planar UV, transforms applied, so the
runtime's minimal GLB reader can take it by name and give it a material.

It also renders the rainy street seen past the booth (wet pavement, street
lamps and their reflections, the far shore's lights) to kulube-backdrop.png.

Usage (from the repository root):
    OUT=$(mktemp -d)
    blender -b --factory-startup -noaudio --python-exit-code 1 \
      --python site/authoring/kulube_build.py -- "$OUT" [--samples N]
Then copy "$OUT/kulube.glb" to site/assets/ and convert the backdrop:
    ffmpeg -i "$OUT/kulube-backdrop.png" -c:v libwebp -quality 72 site/assets/kulube-backdrop.webp
"""

import math
import random
import sys
from pathlib import Path

import bmesh
import bpy
from mathutils import Matrix, Vector

X0 = 7.4375  # the envelope's centre line in the runtime scene


def args():
    argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    out = Path(argv[0]) if argv else Path("/tmp/kulube")
    samples = int(argv[argv.index("--samples") + 1]) if "--samples" in argv else 128
    return out, samples


def clear():
    bpy.ops.wm.read_factory_settings(use_empty=True)


def t(x, y, z):
    """Runtime (three) coordinates to Blender coordinates."""
    return Vector((x, -z, y))


def link(obj):
    bpy.context.scene.collection.objects.link(obj)
    return obj


def mesh_from(name, verts, faces):
    mesh = bpy.data.meshes.new(name)
    mesh.from_pydata([tuple(v) for v in verts], [], faces)
    mesh.update()
    return link(bpy.data.objects.new(name, mesh))


def box(name, lo, hi):
    """Axis-aligned box between two runtime-space corners."""
    (x0, y0, z0), (x1, y1, z1) = lo, hi
    corners = [t(x, y, z) for x in (x0, x1) for y in (y0, y1) for z in (z0, z1)]
    faces = [(0, 1, 3, 2), (4, 6, 7, 5), (0, 4, 5, 1), (2, 3, 7, 6), (0, 2, 6, 4), (1, 5, 7, 3)]
    return mesh_from(name, corners, faces)


def primitive(kind, name, **kw):
    getattr(bpy.ops.mesh, f"primitive_{kind}_add")(**kw)
    obj = bpy.context.active_object
    obj.name = name
    obj.data.name = name
    return obj


def smooth(obj, levels=0):
    if levels:
        mod = obj.modifiers.new("subsurf", "SUBSURF")
        mod.levels = mod.render_levels = levels
    for poly in obj.data.polygons:
        poly.use_smooth = True
    return obj


def ellipsoid(name, centre, radii, segments=32, rings=16):
    obj = primitive("uv_sphere", name, segments=segments, ring_count=rings, radius=1, location=t(*centre))
    obj.scale = (radii[0], radii[2], radii[1])
    return smooth(obj)


def rod(name, a, b, radius, vertices=16):
    a, b = t(*a), t(*b)
    span = b - a
    obj = primitive("cylinder", name, vertices=vertices, radius=radius, depth=span.length, location=(a + b) / 2)
    obj.rotation_euler = span.to_track_quat("Z", "Y").to_euler()
    return smooth(obj)


def tube(name, points, radii, resolution=12, bevel=10):
    """A curve through runtime-space points, round section, radius per point."""
    bpy.ops.object.select_all(action="DESELECT")
    curve = bpy.data.curves.new(name, "CURVE")
    curve.dimensions = "3D"
    curve.bevel_depth = 1.0
    curve.bevel_resolution = bevel // 2
    curve.resolution_u = resolution
    curve.use_fill_caps = True
    spline = curve.splines.new("BEZIER")
    spline.bezier_points.add(len(points) - 1)
    for point, co, radius in zip(spline.bezier_points, points, radii):
        point.co = t(*co)
        point.handle_left_type = point.handle_right_type = "AUTO"
        point.radius = radius
    obj = link(bpy.data.objects.new(name, curve))
    bpy.context.view_layer.objects.active = obj
    obj.select_set(True)
    bpy.ops.object.convert(target="MESH")
    obj = bpy.context.active_object
    obj.name = name
    obj.select_set(False)
    return smooth(obj)


def ring(name, centre, axis, radius, thickness):
    obj = primitive("torus", name, major_radius=radius, minor_radius=thickness, major_segments=24, minor_segments=6, location=t(*centre))
    direction = (t(*axis) - t(0, 0, 0)).normalized()
    obj.rotation_euler = direction.to_track_quat("Z", "Y").to_euler()
    return smooth(obj)


def fold(name, centre, axis, radius, spread, sag, thickness, facing=(0.0, 0.0, 1.0), turn=0.0, steps=7):
    """A fold of cloth: an arc round a limb (runtime space) of `radius` about
    `centre`, perpendicular to `axis`, spanning `spread` degrees either side
    of `facing` (turned by `turn` degrees), its middle sagging `sag` along
    the axis; thickest in the middle, fading out at both ends."""
    a = Vector(axis).normalized()
    f = Vector(facing)
    u = (f - a * f.dot(a)).normalized()
    v = a.cross(u)
    c = Vector(centre)
    points, radii = [], []
    for i in range(steps):
        k = i / (steps - 1)
        angle = math.radians(turn + spread * (2 * k - 1))
        p = c + (u * math.cos(angle) + v * math.sin(angle)) * radius + a * sag * math.sin(math.pi * k)
        points.append(tuple(p))
        radii.append(thickness * (0.25 + 0.75 * math.sin(math.pi * k)))
    return tube(name, points, radii, resolution=4, bevel=4)


def lathe(name, profile, centre, steps=48, arc=None):
    """Revolve (radius, height) points around the vertical axis at centre;
    over a whole turn, or over arc = (from, to) in degrees, left open."""
    cx, cy, cz = centre
    verts, faces = [], []
    count = steps if arc is None else steps + 1
    for step in range(count):
        angle = 2 * math.pi * step / steps if arc is None else math.radians(arc[0] + (arc[1] - arc[0]) * step / steps)
        for r, h in profile:
            verts.append(t(cx + r * math.cos(angle), cy + h, cz + r * math.sin(angle)))
    n = len(profile)
    for step in range(steps):
        a, b = step * n, ((step + 1) % count) * n
        for i in range(n - 1):
            faces.append((a + i, a + i + 1, b + i + 1, b + i))
    return smooth(mesh_from(name, verts, faces))


def outline(name, points, centre, depth, bend=0.0):
    """A front-facing outline (x, y offsets) at centre, extruded towards -z;
    bend curves it back with x² like a lens."""
    cx, cy, cz = centre
    bm = bmesh.new()
    front = [bm.verts.new(t(cx + x, cy + y, cz - bend * x * x)) for x, y in points]
    face = bm.faces.new(front)
    if depth:
        result = bmesh.ops.extrude_face_region(bm, geom=[face])
        moved = [e for e in result["geom"] if isinstance(e, bmesh.types.BMVert)]
        bmesh.ops.translate(bm, verts=moved, vec=t(0, 0, -depth) - t(0, 0, 0))
    bmesh.ops.triangulate(bm, faces=bm.faces[:])
    bmesh.ops.recalc_face_normals(bm, faces=bm.faces[:])
    mesh = bpy.data.meshes.new(name)
    bm.to_mesh(mesh)
    bm.free()
    return link(bpy.data.objects.new(name, mesh))


# --- the booth -------------------------------------------------------------

def booth():
    """The booth as the calm frame shows it: posts and the sign at Dayı's
    depth, the sign just above his head; the wide counter juts out in front
    of the booth to a lip within the visitor's reach; shelves, radio and
    tile close behind him."""
    half = 24
    box("counter", (X0 - 36, -2.5, -24), (X0 + 36, 0, 1.0))
    # Flush with the top, so the sheet slides over it on its way out.
    box("counter-edge", (X0 - 36.6, -3.2, 0.6), (X0 + 36.6, -0.004, 2.4))
    box("counter-front", (X0 - 36, -34, 1.2), (X0 + 36, -3.2, 2.2))
    for side, name in ((-1, "left"), (1, "right")):
        box(f"post-{name}", (X0 + side * half - 1.7, -34, -23.4), (X0 + side * half + 1.7, 39, -20.2))
        box(f"post-back-{name}", (X0 + side * (half - 2) - 1.4, -34, -43), (X0 + side * (half - 2) + 1.4, 39, -40))
        box(f"side-{name}", (X0 + side * half - 0.5, -4, -43), (X0 + side * half + 0.5, 39, -23.4))
    box("beam", (X0 - half - 4, 30, -24.0), (X0 + half + 4, 39, -20.2))
    box("sign", (X0 - 15, 31.4, -20.15), (X0 + 15, 37.6, -19.7))
    box("roof", (X0 - half - 5, 39, -44), (X0 + half + 5, 40.5, -17))
    box("back-wall", (X0 - half, -4, -43), (X0 + half, 39, -42))
    box("shelf-left", (X0 - 22, 7.2, -42), (X0 - 10, 8.0, -35))
    box("shelf-left-high", (X0 - 22, 20.0, -42), (X0 - 10, 20.8, -35))
    rng = random.Random(7)
    x = X0 - 21.5
    index = 0
    while x < X0 - 12:
        width = rng.uniform(1.5, 2.3)
        height = rng.uniform(9.0, 11.0)
        box(f"binder-{index}", (x, 8.0, -41), (x + width, 8.0 + height, -36))
        x += width + 0.25
        index += 1
    for k in range(3):
        box(f"book-{k}", (X0 - 21 + k * 0.2, 20.8 + k * 1.6, -41), (X0 - 13 - k * 0.6, 22.2 + k * 1.6, -36))
    box("shelf-right", (X0 + 10, 9.2, -42), (X0 + 22, 10.0, -35))
    box("radio", (X0 + 11, 10.0, -40), (X0 + 21, 16.6, -36))
    box("radio-grille", (X0 + 11.6, 10.8, -35.98), (X0 + 17, 15.8, -35.9))
    box("tile", (X0 + 12.5, 20.5, -41.9), (X0 + 19.5, 27.5, -41.7))
    for side, name in ((-1, "awning-left"), (1, "awning-right")):
        inner, outer = X0 + side * (half + 4), X0 + side * (half + 22)
        verts, faces = [], []
        scallops = 6
        for i in range(scallops * 4 + 1):
            f = i / (scallops * 4)
            x = inner + (outer - inner) * f
            dip = 1.3 * abs(math.sin(math.pi * f * scallops))
            verts.append(t(x, 39.5 - 6 * f, -20.5))
            verts.append(t(x, 39.5 - 6 * f - 3.0 - dip, -17.5 + 3 * f))
        for i in range(scallops * 4):
            faces.append((2 * i, 2 * i + 2, 2 * i + 3, 2 * i + 1))
        mesh_from(name, verts, faces)
        box(f"{name}-top", (min(inner, outer), 39.0, -32), (max(inner, outer), 40.0, -20.5))


# --- Dayı --------------------------------------------------------------------

def dayi():
    hz = -26.5  # depth of his head's centre
    # Coat: a rounded torso, sloping shoulders.
    torso = box("coat", (X0 - 11.5, -12, -33), (X0 + 11.5, 14, -19.5))
    bm = bmesh.new()
    bm.from_mesh(torso.data)
    for v in bm.verts:
        if v.co.z > 10:
            v.co.x = X0 + (v.co.x - X0) * 0.82
    bm.to_mesh(torso.data)
    bm.free()
    smooth(torso, 2)
    # The wide trench collar: lapels open over the chest, the collar up at the neck.
    for side in (-1, 1):
        pts = [(0, 0), (side * 7.4, 2.0), (side * 9.8, -1.6), (side * 6.2, -8.8), (side * 0.6, -11.0)]
        # Bent back with x², so each lapel rolls over towards the chest.
        lapel = outline(f"lapel-{'left' if side < 0 else 'right'}", pts, (X0 + side * 0.4, 13.2, -19.0), 0.6, bend=0.032)
        smooth(lapel)
    collar = lathe("collar", [(3.9, 0), (5.1, 2.0), (5.8, 4.2), (5.6, 4.7)], (X0, 12.6, hz - 0.4), arc=(155, 385))
    shirt = outline("shirt", [(-1.8, 0), (1.8, 0), (0.9, -6.5), (-0.9, -6.5)], (X0, 13.4, -19.15), 0.2)
    # Crossed arms: upper arms down the sides, forearms folded across.
    elbows = {"left": (X0 - 11.4, 3.9, -19.4), "right": (X0 + 11.4, 4.5, -19.2)}
    for side, name in ((-1, "left"), (1, "right")):
        shoulder = (X0 + side * 12.2, 11.8, -26.5)
        elbow = elbows[name]
        tube(f"upper-arm-{name}", [shoulder, (X0 + side * 12.6, 8.0, -23.5), elbow], [3.25, 3.1, 2.95], 10, 10)
        ellipsoid(f"elbow-{name}", elbow, (3.0, 2.9, 3.1))
        # The sleeve's weight: the heavy cloth hangs from the shoulder in
        # long U-shaped folds on its front, each sagging towards the elbow,
        # closer together as they near it.
        arm = tuple(b - a for a, b in zip(shoulder, elbow))
        outward = (side * 0.6, 0.0, 1.0)
        for k, (f, spread, sag, width) in enumerate(((0.22, 62, 1.8, 0.46), (0.42, 68, 1.5, 0.52), (0.6, 72, 1.15, 0.54), (0.75, 66, 0.8, 0.48))):
            at = tuple(a + (b - a) * f for a, b in zip(shoulder, elbow))
            fold(f"crease-{name}-{k}", at, arm, 3.05, spread, sag, width, facing=outward)
        # Where the elbow bends, the cloth bunches on its inner side, towards
        # the forearm: short, tight folds stacked close.
        inner = {"left": (X0 - 4.0, 5.0, -16.8), "right": (X0 + 4.0, 6.7, -16.0)}[name]
        towards = tuple(b - a for a, b in zip(elbow, inner))
        for k, (f, spread, width) in enumerate(((0.86, 48, 0.34), (0.92, 40, 0.3), (0.97, 34, 0.28))):
            at = tuple(a + (b - a) * f for a, b in zip(shoulder, elbow))
            fold(f"crease-{name}-inner-{k}", at, arm, 2.95, spread, -0.25, width, facing=towards, turn=8 * (k - 1))
        # The trench coat's shoulder strap.
        box(f"epaulette-{name}", (X0 + side * 9.4 - 1.6, 12.6, -27.6), (X0 + side * 9.4 + 1.6, 13.4, -25.0))
    # The lower forearm crosses first and tucks its hand under the right arm;
    # the upper one lies over it, its hand on the left sleeve.
    low = [elbows["left"], (X0 - 4.0, 5.0, -16.8), (X0 + 3.5, 5.6, -16.9), (X0 + 8.6, 5.9, -17.7)]
    high = [elbows["right"], (X0 + 4.0, 6.7, -16.0), (X0 - 3.5, 7.5, -16.2), (X0 - 8.4, 7.9, -17.1)]
    tube("forearm-low", low, [3.05, 2.7, 2.45, 2.25], 14, 10)
    tube("forearm-high", high, [3.05, 2.75, 2.45, 2.12], 14, 10)
    for name, path in (("low", low), ("high", high)):
        end, before = path[-1], path[-2]
        axis = tuple(b - a for a, b in zip(before, end))
        at = tuple(e - 0.18 * a for e, a in zip(end, axis))
        # A deep turned-back cuff: a broad band with a raised edge each side.
        ring(f"cuff-{name}", at, axis, 2.55, 0.62)
        back = tuple(e - 0.55 * a for e, a in zip(end, axis))
        ring(f"cuff-{name}-edge", back, axis, 2.6, 0.32)
        # Out of the bend the sleeve twists in a few loose folds.
        d = tuple(b - a for a, b in zip(path[0], path[1]))
        for k, (f, turn, sag) in enumerate(((0.14, -20, 0.5), (0.3, 15, -0.4), (0.48, -10, 0.45))):
            at = tuple(a + (b - a) * f for a, b in zip(path[0], path[1]))
            fold(f"crease-{name}-{k}", at, d, 2.7 - 0.1 * k, 60, sag, 0.42, facing=(0.0, 0.6, 1.0), turn=turn)
        # The cuff holds the sleeve in: just behind it the cloth gathers in
        # short folds, round the front and the top.
        if name == "high":
            for k, (back_by, turn, spread) in enumerate(((0.62, -12, 46), (0.86, 18, 40), (1.12, -4, 52))):
                at = tuple(e - back_by * a for e, a in zip(end, axis))
                fold(f"crease-{name}-cuff-{k}", at, axis, 2.28, spread, 0.12 * (-1) ** k, 0.32, facing=(0.0, 0.7, 1.0), turn=turn)
    ellipsoid("hand-left", (X0 + 9.4, 5.9, -17.4), (1.6, 1.4, 1.9))
    ellipsoid("hand-right", (X0 - 9.4, 8.1, -17.1), (1.7, 1.45, 2.0))
    # The upper hand's fingers lie over the far sleeve.
    for k in range(4):
        ellipsoid(f"hand-right-finger-{k}", (X0 - 10.6 - 0.15 * k, 8.9 - 0.75 * k, -16.0 + 0.1 * k), (0.95, 0.36, 0.42), 16, 8)
    rod("neck", (X0, 12.5, hz), (X0, 17.5, hz + 0.4), 2.7)
    # Head and face.
    ellipsoid("head", (X0, 21.4, hz), (3.65, 4.9, 4.3), 40, 20)
    # A broad, square jaw, high cheekbones, a heavy brow and a firm chin:
    # the face's silhouette against the dark booth.
    ellipsoid("jaw", (X0, 18.3, hz + 0.9), (3.6, 2.45, 3.5), 32, 16)
    ellipsoid("chin", (X0, 16.9, hz + 2.6), (1.7, 1.15, 1.35), 24, 12)
    for side in (-1, 1):
        ellipsoid(f"cheek-{'left' if side < 0 else 'right'}", (X0 + side * 2.45, 20.1, hz + 2.55), (1.45, 1.3, 1.45), 24, 12)
    ellipsoid("brow", (X0, 22.75, hz + 3.35), (3.25, 0.7, 1.35), 32, 12)
    for side in (-1, 1):
        ellipsoid(f"ear-{'left' if side < 0 else 'right'}", (X0 + side * 3.6, 21.2, hz - 0.3), (0.5, 1.2, 0.9))
    ellipsoid("nose", (X0, 20.8, hz + 4.25), (0.55, 1.45, 0.85))
    ellipsoid("nose-tip", (X0, 19.95, hz + 4.75), (0.72, 0.6, 0.7))
    # Grey hair, swept to one side: a cap over the skull, high at the front.
    hair = ellipsoid("hair", (X0 + 0.25, 22.4, hz - 0.35), (3.95, 4.55, 4.6), 40, 20)
    bpy.context.view_layer.update()
    bm = bmesh.new()
    bm.from_mesh(hair.data)
    # Hairline: high over the forehead, low at the nape (Blender y grows away).
    front_y = -hz - 4.6
    cut = [v for v in bm.verts if (hair.matrix_world @ v.co).z < 24.4 - 0.55 * ((hair.matrix_world @ v.co).y - front_y)]
    bmesh.ops.delete(bm, geom=cut, context="VERTS")
    bm.to_mesh(hair.data)
    bm.free()
    # Swept to one side in tufts from a parting on the left: each lies close
    # over the skull from the parting across to the right temple, the front
    # one lifted a little off the forehead.
    cx, cy, cz, rx, ry, rz = X0 + 0.25, 22.4, hz - 0.35, 3.95, 4.55, 4.6

    def over_skull(x, z, lift):
        inside = 1.0 - ((x - cx) / rx) ** 2 - ((z - cz) / rz) ** 2
        return (x, cy + ry * math.sqrt(max(0.04, inside)) + lift, z)

    for k, (dz, lift, radius) in enumerate(((3.3, 0.55, 0.55), (2.4, 0.42, 0.6), (1.4, 0.34, 0.62), (0.4, 0.3, 0.6),
                                            (-0.6, 0.28, 0.58), (-1.6, 0.26, 0.52), (-2.6, 0.24, 0.48))):
        xs = (-1.9, -0.6, 1.0, 2.5, 3.6, 4.05)
        path = [over_skull(cx + x, cz + dz - 0.18 * i, lift * (1.0 - 0.12 * i)) for i, x in enumerate(xs)]
        tube(f"hair-tuft-{k}", path, [radius * 0.5, radius, radius * 0.95, radius * 0.8, radius * 0.5, radius * 0.15], resolution=6, bevel=4)
    for k, (dz, dx) in enumerate(((2.9, 0.2), (1.0, -0.2), (-0.9, 0.15))):
        xs = (-1.6, 0.2, 1.8, 3.2)
        path = [over_skull(cx + x + dx, cz + dz - 0.2 * i, 0.78) for i, x in enumerate(xs)]
        tube(f"hair-light-{k}", path, [0.1, 0.17, 0.14, 0.04], resolution=6, bevel=4)
    ellipsoid("sideburn-left", (X0 - 3.5, 20.6, hz + 0.3), (0.45, 1.6, 1.1))
    ellipsoid("sideburn-right", (X0 + 3.5, 20.6, hz + 0.3), (0.45, 1.6, 1.1))
    # Aviators: teardrop lenses, curved, set apart from the frame.
    lens = [(-1.45, 0.75), (-0.6, 1.0), (0.5, 0.95), (1.35, 0.7), (1.5, 0.1), (1.25, -0.8),
            (0.6, -1.35), (-0.3, -1.45), (-1.1, -1.05), (-1.5, -0.25)]
    lens = [(x * 1.02, y * 1.02) for x, y in lens]
    eye_y, eye_z = 21.9, hz + 4.75
    for side, name in ((-1, "lens-left"), (1, "lens-right")):
        pts = [(side * -x, y) for x, y in lens] if side > 0 else lens
        if side > 0:
            pts = list(reversed(pts))
        centre = (X0 + side * 1.75, eye_y, eye_z)
        lens_obj = outline(name, pts, centre, 0, bend=0.06)
        rim_points = [(x * 1.08, y * 1.08) for x, y in pts] + [pts[0]]
        frame = tube(f"frame-{'left' if side < 0 else 'right'}", [(centre[0] + x, centre[1] + y, centre[2] - 0.06 * x * x + 0.05) for x, y in rim_points],
                     [0.09] * len(rim_points), resolution=4, bevel=4)
        # Each lens turns in towards the nose and leans a little differently,
        # so a flash catches the two at different places.
        pivot = t(*centre)
        turn = Matrix.Translation(pivot) @ Matrix.Rotation(-side * math.radians(6), 4, "Z") @ Matrix.Rotation(math.radians(6 if side < 0 else -3), 4, "X") @ Matrix.Translation(-pivot)
        for obj in (lens_obj, frame):
            obj.data.transform(turn)
        tube(f"temple-{'left' if side < 0 else 'right'}", [(X0 + side * 3.25, eye_y + 0.75, eye_z - 0.3), (X0 + side * 3.75, eye_y + 0.6, eye_z - 2.5), (X0 + side * 3.75, eye_y + 0.2, eye_z - 5.0)],
             [0.08] * 3, resolution=6, bevel=4)
    tube("bridge", [(X0 - 0.45, eye_y + 0.75, eye_z + 0.1), (X0, eye_y + 0.95, eye_z + 0.2), (X0 + 0.45, eye_y + 0.75, eye_z + 0.1)], [0.08] * 3, 6, 4)
    tube("bridge-low", [(X0 - 0.4, eye_y + 0.15, eye_z + 0.15), (X0, eye_y + 0.25, eye_z + 0.3), (X0 + 0.4, eye_y + 0.15, eye_z + 0.15)], [0.06] * 3, 6, 4)
    # Pala moustache: full under the nose, sweeping down and out, the ends
    # curling up.
    # Pala moustache. It is dense over the upper lip, a mass of hair combed
    # out to each side: several tapering bundles leave the root, one above
    # another, and gather towards the end, which thins and turns up to a
    # point. Under them a core fills the mass. The right side sweeps a little
    # wider and turns up higher. Grey runs through it in a few bundles near
    # the surface, thick enough to stay steady at a phone's size.
    mz = hz + 4.75
    # One mass across the lip: the two sides meet under the nose.
    ellipsoid("moustache-centre", (X0, 19.2, mz + 0.35), (1.4, 0.95, 0.8), 24, 12)
    for side, name, wide, lift in ((-1, "left", 1.0, 0.0), (1, "right", 1.05, 0.22)):
        s = side

        def path(v, dz):
            # v: height in the root (-1 low, 1 high); the bundles converge
            # towards the point.
            return [(X0 - s * 0.35, 19.3 + 0.85 * v, mz + 0.8 + dz), (X0 + s * 1.45, 19.0 + 0.78 * v, mz + 0.65 + dz),
                    (X0 + s * 2.85 * wide, 18.35 + 0.55 * v, mz + 0.05 + dz * 0.8), (X0 + s * 4.05 * wide, 17.85 + 0.32 * v, mz - 0.7 + dz * 0.5),
                    (X0 + s * 4.95 * wide, 18.0 + 0.14 * v + lift * 0.4, mz - 1.2), (X0 + s * 5.5 * wide, 18.55 + lift, mz - 1.45),
                    (X0 + s * 5.72 * wide, 19.25 + lift * 1.3, mz - 1.55)]

        tube(f"moustache-{name}", path(0.0, -0.15), [1.2, 1.15, 0.92, 0.66, 0.42, 0.2, 0.05], resolution=8, bevel=6)
        for k, (v, dz, gain) in enumerate(((0.9, 0.1, 0.46), (0.45, 0.28, 0.55), (0.0, 0.36, 0.58), (-0.45, 0.26, 0.54), (-0.9, 0.05, 0.46))):
            tube(f"moustache-{name}-bundle-{k}", path(v, dz), [r * gain for r in (1.0, 1.0, 0.86, 0.66, 0.46, 0.25, 0.06)], resolution=5, bevel=4)
        # Each grey bundle lies in the front of the mass, just under its
        # skin, so it shows as a lighter streak.
        core = (1.2, 1.15, 0.92, 0.66, 0.42, 0.2, 0.05)
        for k, (v, depth) in enumerate(((0.32, 0.9), (-0.22, 0.93))):
            grey = [(x, y + v * r * 0.6, z + depth * r * math.sqrt(1 - (v * 0.6) ** 2)) for (x, y, z), r in zip(path(0.0, -0.15), core)]
            tube(f"whisker-grey-{name}-{k}", grey, [0.1, 0.14, 0.14, 0.12, 0.09, 0.05, 0.02], resolution=5, bevel=2)


# --- lamp and tea --------------------------------------------------------------

def lamp():
    base = (X0 - 24.0, 0, -13.0)
    lathe("lamp-base", [(0, 0), (3.6, 0), (3.7, 0.5), (3.2, 0.9), (1.0, 1.5), (0.6, 2.0), (0, 2.0)], base)
    neck = [(base[0], 1.8, base[2]), (base[0] + 0.5, 9.0, base[2] - 0.5), (base[0] + 1.6, 16.0, base[2] + 0.4),
            (base[0] + 4.0, 19.5, base[2] + 2.2), (base[0] + 6.8, 18.6, base[2] + 4.2)]
    tube("lamp-neck", neck, [0.42, 0.38, 0.36, 0.34, 0.34], resolution=12, bevel=8)
    shade_at = (base[0] + 8.0, 17.0, base[2] + 3.0)
    shade = lathe("lamp-shade", [(0.9, 3.0), (2.0, 2.6), (3.6, 1.0), (4.4, 0.0), (4.25, -0.15), (3.45, 0.9), (1.85, 2.45), (0.85, 2.8)], (0, 0, 0))
    shade.rotation_euler = (math.radians(-28), math.radians(-30), 0)
    shade.location = t(*shade_at)
    bulb = ellipsoid("lamp-bulb", (shade_at[0] + 0.3, shade_at[1] - 0.5, shade_at[2] + 0.4), (1.1, 1.1, 1.1), 24, 12)
    # The pen cup and a small file box beside the lamp.
    lathe("pen-cup", [(0, 0), (1.5, 0), (1.55, 4.0), (1.4, 4.0), (1.35, 0.3), (0, 0.3)], (X0 - 15.0, 0, -11.0))
    for k, (dx, dz, h, name) in enumerate([(-0.4, 0.2, 6.6, "pen-red"), (0.5, -0.3, 6.2, "pen-gold"), (0.1, 0.5, 5.8, "pencil-cup")]):
        rod(name, (X0 - 15.0 + dx, 0.5, -11.0 + dz), (X0 - 15.0 + dx * 1.6, h, -11.0 + dz * 1.6), 0.22, 8)
    box("file-box", (X0 - 12.8, 0, -15.5), (X0 - 8.2, 3.9, -10.5))


def tea():
    c = (X0 + 16.5, 0, -6.0)
    s = 2.55  # tulip glass: 10 cm tall at its real size, in inches
    outer = [(0.0, 0.0), (0.83, 0.0), (0.9, 0.16), (0.79, 0.47), (0.69, 1.18), (0.65, 1.65),
             (0.73, 2.2), (0.93, 2.91), (1.04, 3.54), (1.07, 3.94)]
    outer = [(r * 1.0, h * 1.0) for r, h in outer]
    inner = [(r - 0.05, h) for r, h in reversed(outer[2:])] + [(0.0, 0.24)]
    glass = lathe("tea-glass", outer + [(1.03, 3.95)] + inner, (c[0], 0.55, c[2]), 48)
    level = 3.2
    liquid = [(0.0, 0.28)] + [(max(0.0, r - 0.07), h) for r, h in outer[2:] if h <= level] + [(0.96, level), (0.0, level)]
    lathe("tea", liquid, (c[0], 0.55, c[2]), 48)
    lathe("saucer", [(0, 0), (1.3, 0), (1.45, 0.17), (2.0, 0.32), (2.3, 0.5), (2.38, 0.56), (2.25, 0.5), (1.8, 0.42), (0.95, 0.42), (0, 0.42)], c, 48)
    rod("spoon", (c[0] + 0.3, 3.7, c[2] - 0.2), (c[0] + 1.15, 5.9, c[2] - 0.9), 0.07, 8)
    # Drawn a size up from life, as in the reference, so the tulip waist
    # reads at the booth's distance.
    pivot = t(*c)
    grow = Matrix.Translation(pivot) @ Matrix.Scale(1.45, 4) @ Matrix.Translation(-pivot)
    for name in ("tea-glass", "tea", "saucer", "spoon"):
        bpy.data.objects[name].data.transform(grow)


def planar_uv(obj):
    """Front projection: u along x, v along height, over the object's bounds."""
    mesh = obj.data
    if not mesh.uv_layers:
        mesh.uv_layers.new()
    uv = mesh.uv_layers.active
    co = [obj.matrix_world @ v.co for v in mesh.vertices]
    xs, zs = [c.x for c in co], [c.z for c in co]
    x0, x1, z0, z1 = min(xs), max(xs), min(zs), max(zs)
    for loop in mesh.loops:
        c = co[loop.vertex_index]
        uv.data[loop.index].uv = ((c.x - x0) / max(1e-6, x1 - x0), (c.z - z0) / max(1e-6, z1 - z0))


def export(out):
    meshes = [o for o in bpy.context.scene.objects if o.type == "MESH"]
    bpy.ops.object.select_all(action="DESELECT")
    for obj in meshes:
        obj.select_set(True)
    bpy.context.view_layer.objects.active = meshes[0]
    bpy.ops.object.convert(target="MESH")
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    for obj in meshes:
        planar_uv(obj)
        obj.data.materials.clear()
    bpy.ops.export_scene.gltf(
        filepath=str(out / "kulube.glb"), export_format="GLB", export_yup=True, export_apply=True,
        export_texcoords=True, export_normals=True, export_materials="NONE", export_animations=False,
        export_cameras=False, export_lights=False, use_selection=True)


# --- the street outside ----------------------------------------------------------

def emission(name, color, strength):
    mat = bpy.data.materials.new(name)
    mat.use_nodes = True
    nodes = mat.node_tree.nodes
    for n in [n for n in nodes if n.type == "BSDF_PRINCIPLED"]:
        nodes.remove(n)
    node = nodes.new("ShaderNodeEmission")
    node.inputs["Color"].default_value = (*color, 1)
    node.inputs["Strength"].default_value = strength
    mat.node_tree.links.new(node.outputs[0], next(n for n in nodes if n.type == "OUTPUT_MATERIAL").inputs["Surface"])
    return mat


def surface(name, color, roughness, metallic=0.0):
    mat = bpy.data.materials.new(name)
    mat.use_nodes = True
    bsdf = next(n for n in mat.node_tree.nodes if n.type == "BSDF_PRINCIPLED")
    bsdf.inputs["Base Color"].default_value = (*color, 1)
    bsdf.inputs["Roughness"].default_value = roughness
    bsdf.inputs["Metallic"].default_value = metallic
    return mat


def backdrop(out, samples):
    """The view past the booth: a wet promenade on the left with its lamps,
    the water and the far shore's lights on the right. Rendered once; the
    runtime draws the rain and the lightning over it."""
    clear()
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
        pass
    scene.cycles.samples = samples
    scene.cycles.use_denoising = True
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.look = "AgX - Medium High Contrast"
    world = bpy.data.worlds.new("sky")
    world.use_nodes = True
    sky = world.node_tree.nodes["Background"]
    sky.inputs[0].default_value = (0.012, 0.016, 0.045, 1)
    sky.inputs[1].default_value = 1.0
    scene.world = world
    wet = surface("wet", (0.02, 0.022, 0.03), 0.08)
    stone = surface("stone", (0.03, 0.03, 0.035), 0.7)
    water = surface("water", (0.005, 0.008, 0.016), 0.04)
    warm = emission("lamp", (1.0, 0.62, 0.26), 40)
    window = emission("window", (1.0, 0.58, 0.24), 6)
    far = emission("far", (1.0, 0.66, 0.32), 30)
    # Ground: the promenade (left) and the water (right), meeting at a quay.
    bpy.ops.mesh.primitive_plane_add(size=1, location=(-60, 200, 0))
    ground = bpy.context.active_object
    ground.scale = (140, 420, 1)
    ground.data.materials.append(wet)
    bpy.ops.mesh.primitive_plane_add(size=1, location=(170, 400, -0.5))
    sea = bpy.context.active_object
    sea.scale = (320, 800, 1)
    sea.data.materials.append(water)
    rng = random.Random(11)
    # Lamps along the promenade, receding.
    for i in range(14):
        y = 40 + i * 42
        x = 10 + i * 1.5
        bpy.ops.mesh.primitive_cylinder_add(radius=0.25, depth=13, location=(x, y, 6.5))
        bpy.context.active_object.data.materials.append(stone)
        bpy.ops.mesh.primitive_uv_sphere_add(radius=0.75, location=(x, y, 13.4))
        bpy.context.active_object.data.materials.append(warm)
        bpy.ops.mesh.primitive_cylinder_add(radius=0.5, depth=2.4, location=(x + 3.5, y - 2, 1.2))
        bpy.context.active_object.data.materials.append(stone)
    # Buildings on the left with a few lit windows.
    for i in range(10):
        y = 30 + i * 70
        width, height = rng.uniform(30, 50), rng.uniform(30, 70)
        bpy.ops.mesh.primitive_cube_add(size=1, location=(-40 - width / 2, y, height / 2))
        block = bpy.context.active_object
        block.scale = (width, 50, height)
        block.data.materials.append(stone)
        for _ in range(rng.randint(2, 5)):
            bpy.ops.mesh.primitive_plane_add(size=1, location=(-39.8, y + rng.uniform(-18, 18), rng.uniform(6, height - 6)), rotation=(0, math.radians(90), 0))
            pane = bpy.context.active_object
            pane.scale = (5, 3.4, 1)
            pane.data.materials.append(window)
    # The far shore: a band of lights, domes and minarets in silhouette.
    shore = surface("shore", (0.01, 0.012, 0.025), 0.9)
    bpy.ops.mesh.primitive_cube_add(size=1, location=(260, 900, 6))
    ridge = bpy.context.active_object
    ridge.scale = (420, 30, 12)
    ridge.data.materials.append(shore)
    for k in range(3):
        cx = 220 + k * 55
        bpy.ops.mesh.primitive_uv_sphere_add(radius=16 - k * 3, location=(cx, 900, 16))
        bpy.context.active_object.data.materials.append(shore)
        for side in (-1, 1):
            bpy.ops.mesh.primitive_cylinder_add(radius=0.9, depth=46 - k * 6, location=(cx + side * (22 - k * 3), 900, 23 - k * 3))
            bpy.context.active_object.data.materials.append(shore)
    for _ in range(120):
        bpy.ops.mesh.primitive_uv_sphere_add(radius=rng.uniform(0.5, 1.2), location=(rng.uniform(120, 420), 880, rng.uniform(2, 14)))
        bpy.context.active_object.data.materials.append(far)
    cam = bpy.data.objects.new("cam", bpy.data.cameras.new("cam"))
    scene.collection.objects.link(cam)
    cam.data.lens = 24
    cam.location = (40, -40, 16)
    cam.rotation_euler = (math.radians(88), 0, 0)
    scene.camera = cam
    scene.render.resolution_x, scene.render.resolution_y = 2400, 1000
    scene.render.filepath = str(out / "kulube-backdrop.png")
    bpy.ops.render.render(write_still=True)


def main():
    out, samples = args()
    out.mkdir(parents=True, exist_ok=True)
    clear()
    booth()
    before = set(bpy.data.objects.keys())
    dayi()
    for name in set(bpy.data.objects.keys()) - before:
        bpy.data.objects[name].location.y += 2
    lamp()
    tea()
    export(out)
    backdrop(out, samples)


main()
