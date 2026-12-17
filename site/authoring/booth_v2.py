#!/usr/bin/env python3
"""DayıStegoSolver V2 — Fresh Denetim Kulübesi & Envelope Scene in Blender 4.5 LTS.

Builds an all-new public-side inspection window, organic sculpted Dayı character,
manicured props (manifold lamp, ince belli tulip tea with inner spoon, Iznik tile,
vintage radio), and independently movable envelope/flap/clasp/dossier meshes.

Runtime coordinate convention (three.js):
  x = right, y = up, z = towards viewer.
  Blender (bx, by, bz) = (x, -z, y).
Counter top is at y = 0.0.
"""
import argparse
import math
import random
import sys
from pathlib import Path

import bmesh
import bpy
from mathutils import Matrix, Vector

def parse_args():
    argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
    parser = argparse.ArgumentParser(description="Build the Dayı V2 booth assets.")
    parser.add_argument("out", nargs="?", type=Path, default=Path("booth-v2-build"))
    parser.add_argument("--samples", type=int, default=48)
    parser.add_argument("--skip-backdrop", action="store_true")
    args = parser.parse_args(argv)
    return args.out.resolve(), args.samples, args.skip_backdrop


def clear():
    bpy.ops.wm.read_homefile(use_empty=True)


def t(x, y, z):
    return Vector((x, -z, y))


def link(obj):
    bpy.context.scene.collection.objects.link(obj)
    return obj


def smooth(obj, levels=0):
    if levels:
        mod = obj.modifiers.new("subsurf", "SUBSURF")
        mod.levels = mod.render_levels = levels
    for p in obj.data.polygons:
        p.use_smooth = True
    return obj


def mesh_from(name, verts, faces):
    m = bpy.data.meshes.new(name)
    m.from_pydata([tuple(v) for v in verts], [], faces)
    m.update()
    return link(bpy.data.objects.new(name, m))


def box(name, lo, hi, bevel=0.0):
    (x0, y0, z0), (x1, y1, z1) = lo, hi
    corners = [t(x, y, z) for x in (x0, x1) for y in (y0, y1) for z in (z0, z1)]
    faces = [(0, 1, 3, 2), (4, 6, 7, 5), (0, 4, 5, 1), (2, 3, 7, 6), (0, 2, 6, 4), (1, 5, 7, 3)]
    obj = mesh_from(name, corners, faces)
    if bevel > 0:
        mod = obj.modifiers.new("bevel", "BEVEL")
        mod.width = bevel
        mod.segments = 2
        smooth(obj)
    return obj


def rod(name, a, b, radius, vertices=16):
    a, b = t(*a), t(*b)
    span = b - a
    bpy.ops.mesh.primitive_cylinder_add(vertices=vertices, radius=radius, depth=span.length, location=(a + b) / 2)
    obj = bpy.context.active_object
    obj.name = name
    obj.data.name = name
    obj.rotation_euler = span.to_track_quat("Z", "Y").to_euler()
    return smooth(obj)


def tube(name, points, radii, resolution=10, bevel=8):
    bpy.ops.object.select_all(action="DESELECT")
    curve = bpy.data.curves.new(name, "CURVE")
    curve.dimensions = "3D"
    curve.bevel_depth = 1.0
    curve.bevel_resolution = bevel // 2
    curve.resolution_u = resolution
    curve.use_fill_caps = True
    spline = curve.splines.new("BEZIER")
    spline.bezier_points.add(len(points) - 1)
    for pt, co, r in zip(spline.bezier_points, points, radii):
        pt.co = t(*co)
        pt.handle_left_type = pt.handle_right_type = "AUTO"
        pt.radius = r
    obj = link(bpy.data.objects.new(name, curve))
    bpy.context.view_layer.objects.active = obj
    obj.select_set(True)
    bpy.ops.object.convert(target="MESH")
    obj = bpy.context.active_object
    obj.name = name
    obj.select_set(False)
    return smooth(obj)


def lathe(name, profile, centre, steps=48):
    # Traverse the outside from bottom to top, including for the lamp hood.
    if signed_area_twice(profile) < 0:
        profile = profile[::-1]
    bm = bmesh.new()
    rings = []
    for i in range(steps):
        ang = 2 * math.pi * i / steps
        ca, sa = math.cos(ang), math.sin(ang)
        ring = [bm.verts.new(t(centre[0] + r * ca, centre[1] + h, centre[2] + r * sa)) for r, h in profile]
        rings.append(ring)
    for i in range(steps):
        r0, r1 = rings[i], rings[(i + 1) % steps]
        for j in range(len(profile) - 1):
            bm.faces.new((r0[j], r0[j + 1], r1[j + 1], r1[j]))
    bmesh.ops.remove_doubles(bm, verts=bm.verts, dist=1e-4)
    m = bpy.data.meshes.new(name)
    bm.to_mesh(m)
    bm.free()
    obj = link(bpy.data.objects.new(name, m))
    return smooth(obj)


def signed_area_twice(points):
    return sum(x0 * y1 - x1 * y0 for (x0, y0), (x1, y1) in zip(points, points[1:] + points[:1]))


def poly_extrude(name, pts_2d, origin, depth, curve_z=0.0):
    if signed_area_twice(pts_2d) < 0:
        pts_2d = pts_2d[::-1]
    bm = bmesh.new()
    front = [bm.verts.new(t(origin[0] + x, origin[1] + y, origin[2] - curve_z * (x * x))) for x, y in pts_2d]
    back = [bm.verts.new(t(origin[0] + x, origin[1] + y, origin[2] - depth - curve_z * (x * x))) for x, y in pts_2d]
    bm.faces.new(front)
    bm.faces.new(list(reversed(back)))
    n = len(pts_2d)
    for i in range(n):
        j = (i + 1) % n
        bm.faces.new((front[j], front[i], back[i], back[j]))
    m = bpy.data.meshes.new(name)
    bm.to_mesh(m)
    bm.free()
    obj = link(bpy.data.objects.new(name, m))
    return smooth(obj)


# --- 1. Public-Side Inspection Window & Booth --------------------------------

def build_booth():
    # Deep rain-slicked counter extending cleanly toward visitor
    box("counter-top", (-38.0, -2.2, -26.0), (38.0, 0.0, 4.5), bevel=0.25)
    box("counter-lip", (-38.8, -3.2, 2.2), (38.8, -0.02, 5.2), bevel=0.22)
    box("counter-front", (-38.0, -34.0, 0.8), (38.0, -3.2, 2.6))

    # Inspection window outer frame & recessed depth
    half = 23.5
    for side, name in ((-1, "left"), (1, "right")):
        px = side * half
        box(f"win-frame-{name}", (px - 1.8, -34.0, -22.5), (px + 1.8, 38.5, -18.8), bevel=0.15)
        box(f"win-back-post-{name}", (px - 1.2, -34.0, -44.0), (px + 1.2, 38.5, -41.0))
        for edge, y0, y1, z0, z1 in (
            ("base", -2.5, 0.5, -43.5, -22.5),
            ("top", 37.5, 38.5, -43.5, -22.5),
            ("back", 0.5, 37.5, -43.5, -41.0),
            ("front", 0.5, 37.5, -23.0, -22.5),
        ):
            box(f"win-side-wall-{name}-{edge}", (px - 0.45, y0, z0), (px + 0.45, y1, z1))
        # Side window mullions & glass panes
        for k, wy in enumerate((10.5, 22.0)):
            box(f"win-mullion-{name}-h-{k}", (px - 0.6, wy - 0.35, -41.5), (px + 0.6, wy + 0.35, -22.5))
        box(f"win-mullion-{name}-v", (px - 0.6, 0.0, -32.8), (px + 0.6, 38.0, -32.0))
        box(f"win-glass-{name}", (px - 0.08, 0.5, -41.0), (px + 0.08, 37.5, -23.0))

        # Carved decorative wooden corner brackets under header beam
        pts = [(0.0, 0.0), (side * -6.8, 0.0), (side * -6.8, -1.5), (side * -3.0, -3.2), (side * -1.1, -6.8), (0.0, -6.8)]
        poly_extrude(f"win-bracket-{name}", pts, (px - side * 1.6, 29.8, -19.8), 1.4)

    box("win-header", (-half - 4.5, 29.8, -22.8), (half + 4.5, 38.5, -18.8), bevel=0.18)
    box("win-roof", (-half - 5.5, 38.5, -45.0), (half + 5.5, 40.2, -16.0))
    box("back-wall", (-half, -4.0, -44.0), (half, 38.5, -43.0))

    # Recessed weathered enamel signboard + 4 bolts
    box("sign-board", (-15.2, 30.8, -18.75), (15.2, 37.2, -18.35), bevel=0.06)
    for k, (bx, by) in enumerate(((-14.2, 36.2), (14.2, 36.2), (-14.2, 31.8), (14.2, 31.8))):
        rod(f"sign-bolt-{k}", (bx, by, -18.4), (bx, by, -18.18), 0.22, 10)

    # Scalloped burgundy awnings + raindrop beads
    for side, name in ((-1, "awning-left"), (1, "awning-right")):
        inner, outer = side * (half + 4.0), side * (half + 23.0)
        verts, faces = [], []
        scallops = 6
        for i in range(scallops * 4 + 1):
            f = i / (scallops * 4)
            x = inner + (outer - inner) * f
            dip = 1.35 * abs(math.sin(math.pi * f * scallops))
            verts.append(t(x, 39.2 - 6.0 * f, -19.5))
            verts.append(t(x, 39.2 - 6.0 * f - 3.2 - dip, -16.5 + 3.0 * f))
        for i in range(scallops * 4):
            faces.append((2 * i, 2 * i + 2, 2 * i + 3, 2 * i + 1))
        smooth(mesh_from(name, verts, faces))
        box(f"{name}-top", (min(inner, outer), 38.5, -32.0), (max(inner, outer), 39.6, -19.5))

    # Interior shelves, binders, books, Iznik tile (strictly in front of frame), vintage radio
    box("shelf-left", (-22.0, 8.0, -43.0), (-10.0, 8.8, -35.5))
    box("shelf-left-high", (-22.0, 20.5, -43.0), (-10.0, 21.3, -35.5))
    rng = random.Random(17)
    bx = -21.4
    idx = 0
    while bx < -11.8:
        w = rng.uniform(1.5, 2.2)
        h = rng.uniform(8.8, 10.8)
        box(f"binder-{idx}", (bx, 8.8, -42.0), (bx + w, 8.8 + h, -36.5), bevel=0.05)
        bx += w + 0.25
        idx += 1
    for k in range(3):
        box(f"book-{k}", (-21.0 + k * 0.25, 21.3 + k * 1.55, -42.0), (-13.0 - k * 0.5, 22.7 + k * 1.55, -36.5), bevel=0.04)

    box("shelf-right", (10.0, 9.5, -43.0), (22.0, 10.3, -35.5))
    box("radio-body", (10.8, 10.3, -41.0), (21.2, 17.0, -36.2), bevel=0.18)
    box("radio-grille", (11.4, 11.1, -36.18), (16.8, 16.1, -36.02))
    box("radio-dial", (17.3, 13.2, -36.18), (20.4, 15.8, -36.02))
    for k, rx in enumerate((18.0, 19.7)):
        rod(f"radio-knob-{k}", (rx, 11.6, -36.15), (rx, 11.6, -35.6), 0.42, 16)
    rod("radio-antenna", (19.6, 17.0, -38.5), (22.2, 27.0, -40.0), 0.08, 8)

    # Tile frame strictly BEHIND tile face
    box("tile-frame", (11.8, 20.0, -42.9), (20.2, 28.4, -42.55))
    box("tile-face", (12.4, 20.6, -42.55), (19.6, 27.8, -42.25))


# --- 2. Organic Sculpted Dayı Character --------------------------------------

def build_dayi():
    hz = -27.5  # head centre z

    # Unified anatomically sculpted head + jaw + brow + nose + neck
    bm = bmesh.new()
    bmesh.ops.create_uvsphere(bm, u_segments=40, v_segments=28, radius=1.0)
    for v in bm.verts:
        x, y, z = v.co.x, v.co.y, v.co.z
        # Map sphere: x=right, y=-front, z=up
        sx = 3.55 * x
        sy = 4.15 * y
        sz = 4.65 * z
        # Taper lower half into strong square jaw/chin
        if z < 0:
            jaw_w = 1.0 - 0.14 * (-z)
            sx *= jaw_w
            if y < -0.2:
                sy -= 0.45 * (-z) * (-y)
        # Subtle brow ridge
        if 0.18 < z < 0.48 and y < -0.4:
            sy -= 0.35 * math.sin((z - 0.18) / 0.30 * math.pi) * (-y)
        # Recessed eye sockets
        if -0.06 < z < 0.22 and y < -0.55 and 0.18 < abs(x) < 0.72:
            sy += 0.32 * math.sin((abs(x) - 0.18) / 0.54 * math.pi)
        # Nose bridge & tip
        if -0.22 < z < 0.26 and y < -0.75 and abs(x) < 0.24:
            nose_t = math.cos((abs(x) / 0.24) * math.pi * 0.5)
            nose_v = math.sin(max(0.0, (0.26 - z) / 0.48) * math.pi * 0.75)
            sy -= 1.05 * nose_t * nose_v
        v.co = Vector((sx, sy - hz, sz + 21.4))
    head_mesh = bpy.data.meshes.new("dayi-head")
    bm.to_mesh(head_mesh)
    bm.free()
    smooth(link(bpy.data.objects.new("dayi-head", head_mesh)))

    # Neck
    rod("dayi-neck", (0.0, 12.2, hz - 0.4), (0.0, 17.5, hz + 0.1), 2.55, 24)

    # Ears
    for side, name in ((-1, "left"), (1, "right")):
        bpy.ops.mesh.primitive_uv_sphere_add(segments=16, ring_count=10, radius=1.0, location=t(side * 3.55, 21.0, hz - 0.3))
        ear = bpy.context.active_object
        ear.name = f"dayi-ear-{name}"
        ear.scale = (0.45, 0.85, 1.15)
        smooth(ear)

    # Natural side-parted salt-and-pepper grey hair (hugging skull & temples, zero pompadour)
    bm_h = bmesh.new()
    bmesh.ops.create_uvsphere(bm_h, u_segments=36, v_segments=20, radius=1.0)
    keep = []
    for v in bm_h.verts:
        x, y, z = v.co.x, v.co.y, v.co.z
        wx = 3.82 * x + 0.15
        wy = 4.35 * y - hz - 0.25
        wz = 4.55 * z + 21.95
        v.co = Vector((wx, wy, wz))
        # Keep upper/back/side hair above brow & ears
        if wz < 23.6 - 0.42 * (wy - (-hz - 4.4)):
            keep.append(v)
    bmesh.ops.delete(bm_h, geom=keep, context="VERTS")
    h_mesh = bpy.data.meshes.new("dayi-hair-cap")
    bm_h.to_mesh(h_mesh)
    bm_h.free()
    smooth(link(bpy.data.objects.new("dayi-hair-cap", h_mesh)))

    def skull_pt(x, z, lift):
        inside = 1.0 - ((x - 0.15) / 3.85) ** 2 - ((z - (hz - 0.25)) / 4.35) ** 2
        y = 21.95 + 4.45 * math.sqrt(max(0.03, inside)) + lift
        return (x, y, z)

    for k, (dz, lift, rad) in enumerate((
        (3.1, 0.28, 0.52), (2.2, 0.25, 0.58), (1.3, 0.22, 0.60),
        (0.4, 0.18, 0.58), (-0.5, 0.16, 0.54), (-1.4, 0.14, 0.50), (-2.3, 0.12, 0.45)
    )):
        xs = (-2.6, -1.2, 0.2, 1.7, 3.0, 3.85)
        path = [skull_pt(x, hz + dz - 0.14 * i, lift * (1.0 - 0.12 * i)) for i, x in enumerate(xs)]
        tube(f"dayi-hair-lock-{k}", path, [rad * 0.5, rad, rad * 0.95, rad * 0.85, rad * 0.6, rad * 0.2], 6, 4)

    for k, (dz, dx) in enumerate(((2.6, 0.0), (1.0, -0.1), (-0.4, 0.1), (-1.5, 0.2))):
        xs = (-2.2, -0.5, 1.2, 2.9)
        path = [skull_pt(x + dx, hz + dz - 0.15 * i, 0.36) for i, x in enumerate(xs)]
        tube(f"dayi-hair-silver-{k}", path, [0.08, 0.14, 0.12, 0.04], 6, 4)

    for side, name in ((-1, "left"), (1, "right")):
        rod(f"dayi-sideburn-{name}", (side * 3.55, 22.0, hz + 0.4), (side * 3.55, 19.3, hz + 0.3), 0.42, 12)

    # Aviator sunglasses: slim wire frame + curved teardrop lenses
    lens_2d = [(-1.38, 0.70), (-0.55, 0.96), (0.50, 0.92), (1.30, 0.65), (1.42, 0.08),
               (1.18, -0.78), (0.52, -1.28), (-0.28, -1.38), (-1.05, -0.98), (-1.42, -0.22)]
    eye_y, eye_z = 21.75, hz + 4.55
    for side, name in ((-1, "left"), (1, "right")):
        pts = [(side * -x, y) for x, y in lens_2d] if side > 0 else lens_2d
        if side > 0:
            pts = list(reversed(pts))
        c = (side * 1.68, eye_y, eye_z)
        l_obj = poly_extrude(f"dayi-lens-{name}", pts, c, 0.04, curve_z=0.06)
        rim_pts = [(x * 1.06, y * 1.06) for x, y in pts] + [pts[0]]
        f_obj = tube(f"dayi-frame-{name}", [(c[0] + x, c[1] + y, c[2] - 0.06 * x * x + 0.04) for x, y in rim_pts], [0.075] * len(rim_pts), 4, 4)
        piv = t(*c)
        rot = Matrix.Translation(piv) @ Matrix.Rotation(-side * math.radians(5), 4, "Z") @ Matrix.Rotation(math.radians(5 if side < 0 else -3), 4, "X") @ Matrix.Translation(-piv)
        l_obj.data.transform(rot)
        f_obj.data.transform(rot)
        tube(f"dayi-temple-{name}", [(side * 3.15, eye_y + 0.7, eye_z - 0.3), (side * 3.65, eye_y + 0.55, eye_z - 2.4), (side * 3.65, eye_y + 0.15, eye_z - 4.8)], [0.07] * 3, 6, 4)
    tube("dayi-bridge-top", [(-0.45, eye_y + 0.72, eye_z + 0.08), (0.0, eye_y + 0.90, eye_z + 0.18), (0.45, eye_y + 0.72, eye_z + 0.08)], [0.07] * 3, 6, 4)
    tube("dayi-bridge-low", [(-0.38, eye_y + 0.16, eye_z + 0.12), (0.0, eye_y + 0.24, eye_z + 0.24), (0.38, eye_y + 0.16, eye_z + 0.12)], [0.055] * 3, 6, 4)

    # Tapered pala bıyık (dense central brush sweeping wide & curling cleanly to fine tips)
    mz = hz + 4.45
    bpy.ops.mesh.primitive_uv_sphere_add(segments=20, ring_count=10, radius=1.0, location=t(0.0, 19.05, mz + 0.25))
    mc = bpy.context.active_object
    mc.name = "dayi-moustache-core"
    mc.scale = (1.25, 0.75, 0.72)
    smooth(mc)
    for side, name, wide, lift in ((-1, "left", 1.0, 0.0), (1, "right", 1.04, 0.18)):
        def mpath(v, dz):
            return [
                (-side * 0.25, 19.15 + 0.65 * v, mz + 0.65 + dz),
                (side * 1.45, 18.88 + 0.60 * v, mz + 0.50 + dz),
                (side * 2.85 * wide, 18.25 + 0.42 * v, mz - 0.05 + dz * 0.7),
                (side * 4.05 * wide, 17.75 + 0.24 * v, mz - 0.75 + dz * 0.4),
                (side * 4.95 * wide, 17.92 + 0.10 * v + lift * 0.35, mz - 1.18),
                (side * 5.45 * wide, 18.45 + lift, mz - 1.38),
                (side * 5.65 * wide, 19.10 + lift * 1.25, mz - 1.45),
            ]
        tube(f"dayi-moustache-wing-{name}", mpath(0.0, -0.10), [1.05, 1.0, 0.80, 0.56, 0.34, 0.16, 0.04], 8, 6)
        for k, (v, dz, g) in enumerate(((0.85, 0.08, 0.42), (0.35, 0.24, 0.52), (-0.20, 0.26, 0.52), (-0.75, 0.06, 0.44))):
            tube(f"dayi-moustache-strand-{name}-{k}", mpath(v, dz), [r * g for r in (0.95, 0.92, 0.78, 0.58, 0.38, 0.20, 0.05)], 5, 4)
        core_r = (1.05, 1.0, 0.80, 0.56, 0.34, 0.16, 0.04)
        for k, (v, dep) in enumerate(((0.30, 0.88), (-0.25, 0.90))):
            gpts = [(x, y + v * r * 0.55, z + dep * r * math.sqrt(1 - (v * 0.55) ** 2)) for (x, y, z), r in zip(mpath(0.0, -0.10), core_r)]
            tube(f"dayi-moustache-grey-{name}-{k}", gpts, [0.08, 0.11, 0.11, 0.09, 0.06, 0.04, 0.015], 5, 2)

    # Broad-collared trench coat torso + draped lapels + folded arms
    torso = box("dayi-coat", (-11.2, -12.0, -33.5), (11.2, 13.8, -20.5))
    bm_t = bmesh.new()
    bm_t.from_mesh(torso.data)
    for v in bm_t.verts:
        if v.co.z > 9.5:
            v.co.x *= 0.84
    bm_t.to_mesh(torso.data)
    bm_t.free()
    smooth(torso, 2)

    # Rolled lapels & high collar
    for side, name in ((-1, "left"), (1, "right")):
        pts = [(0.0, 0.0), (side * 6.8, 1.8), (side * 9.0, -1.5), (side * 5.8, -8.5), (side * 0.5, -10.5)]
        poly_extrude(f"dayi-lapel-{name}", pts, (side * 0.4, 13.0, -20.0), 0.55, curve_z=0.028)
    # Collar horseshoe
    bm_c = bmesh.new()
    prof = [(3.8, 0.0), (4.9, 1.9), (5.5, 4.1), (5.3, 4.5)]
    c_steps = 28
    c_rings = []
    for i in range(c_steps + 1):
        ang = math.radians(150 + (240 * i / c_steps))
        ca, sa = math.cos(ang), math.sin(ang)
        c_rings.append([bm_c.verts.new(t(r * ca, 12.5 + h, hz - 0.4 + r * sa)) for r, h in prof])
    for i in range(c_steps):
        for j in range(len(prof) - 1):
            bm_c.faces.new((c_rings[i][j], c_rings[i + 1][j], c_rings[i + 1][j + 1], c_rings[i][j + 1]))
    c_mesh = bpy.data.meshes.new("dayi-collar")
    bm_c.to_mesh(c_mesh)
    bm_c.free()
    smooth(link(bpy.data.objects.new("dayi-collar", c_mesh)))
    poly_extrude("dayi-shirt", [(-1.8, 0), (1.8, 0), (0.9, -6.5), (-0.9, -6.5)], (0.0, 13.2, -20.1), 0.2)

    # Natural folded left (lower) arm + articulated right (upper) arm for shoulder/elbow/wrist pose
    elbows = {"left": (-11.2, 4.2, -20.2)}
    sh_l = (-11.8, 11.8, -27.2)
    tube("dayi-arm-left", [sh_l, (-12.2, 8.0, -24.2), elbows["left"]], [3.15, 2.95, 2.8], 10, 10)
    low = [elbows["left"], (-3.8, 5.1, -17.6), (3.5, 5.7, -17.7), (8.4, 6.0, -18.5)]
    tube("dayi-forearm-low", low, [2.85, 2.55, 2.35, 2.15], 14, 10)
    end_l, before_l = low[-1], low[-2]
    axis_l = tuple(b - a for a, b in zip(before_l, end_l))
    at_l = tuple(e - 0.16 * a for e, a in zip(end_l, axis_l))
    bpy.ops.mesh.primitive_torus_add(major_radius=2.18, minor_radius=0.22, major_segments=24, minor_segments=8, location=t(*at_l))
    cf_l = bpy.context.active_object
    cf_l.name = "dayi-cuff-left"
    cf_l.rotation_euler = (t(*before_l) - t(*end_l)).normalized().to_track_quat("Z", "Y").to_euler()
    smooth(cf_l)
    bpy.ops.mesh.primitive_uv_sphere_add(segments=18, ring_count=10, radius=1.0, location=t(9.2, 6.0, -18.2))
    hd_l = bpy.context.active_object
    hd_l.name = "dayi-hand-left"
    hd_l.scale = (1.65, 1.85, 1.35)
    smooth(hd_l)

    # Articulated right arm built at local origins along +Z for runtime 2-bone IK
    tube("dayi-upper-right", [(0.0, 0.0, 0.0), (0.0, 0.0, 5.3), (0.0, 0.0, 10.6)], [3.15, 2.95, 2.78], 10, 10)
    tube("dayi-forearm-right", [(0.0, 0.0, 0.0), (0.0, 0.0, 5.8), (0.0, 0.0, 11.7), (0.0, 0.0, 17.5)], [2.78, 2.50, 2.28, 2.08], 14, 10)
    bpy.ops.mesh.primitive_torus_add(major_radius=2.16, minor_radius=0.22, major_segments=24, minor_segments=8, location=t(0.0, 0.0, 16.4))
    cf_r = bpy.context.active_object
    cf_r.name = "dayi-cuff-right"
    cf_r.rotation_euler = (t(0.0, 0.0, 0.0) - t(0.0, 0.0, 1.0)).normalized().to_track_quat("Z", "Y").to_euler()
    smooth(cf_r)

    # Wrist-origin palm + tucked thumb & curled fingers (dayi-hand-right)
    bpy.ops.mesh.primitive_uv_sphere_add(segments=18, ring_count=10, radius=1.0, location=t(0.0, 0.0, 1.0))
    hd_r = bpy.context.active_object
    hd_r.name = "dayi-hand-right"
    hd_r.scale = (1.55, 0.95, 1.45)
    smooth(hd_r)
    thumb = tube("_tmp-thumb", [(-0.95, -0.1, 0.6), (-1.45, -0.25, 1.3), (-1.25, -0.35, 1.95)], [0.36, 0.30, 0.22], 6, 4)
    ring_f = tube("_tmp-ring", [(0.75, -0.05, 1.5), (0.85, -0.55, 2.25), (0.72, -0.95, 1.75)], [0.30, 0.26, 0.20], 6, 4)
    pinky_f = tube("_tmp-pinky", [(1.22, -0.1, 1.35), (1.30, -0.55, 2.0), (1.18, -0.88, 1.55)], [0.26, 0.22, 0.17], 6, 4)
    bpy.ops.object.select_all(action="DESELECT")
    for o in (hd_r, thumb, ring_f, pinky_f):
        o.select_set(True)
    bpy.context.view_layer.objects.active = hd_r
    bpy.ops.object.join()

    # Two sculpted push fingertips (index & middle) at wrist local origin
    f_idx = tube("dayi-fingers-push", [(-0.45, 0.02, 1.6), (-0.45, 0.06, 2.55), (-0.45, -0.25, 3.35)], [0.34, 0.29, 0.23], 8, 6)
    f_mid = tube("_tmp-mid-finger", [(0.25, 0.04, 1.6), (0.25, 0.08, 2.60), (0.25, -0.25, 3.38)], [0.34, 0.29, 0.23], 8, 6)
    bpy.ops.object.select_all(action="DESELECT")
    f_idx.select_set(True)
    f_mid.select_set(True)
    bpy.context.view_layer.objects.active = f_idx
    bpy.ops.object.join()


# --- 3. Manifold Lamp & Ince Belli Tea ---------------------------------------

def build_props():
    bx, bz = -16.2, -13.0
    lathe("lamp-base", [(0, 0), (3.4, 0), (3.5, 0.5), (3.0, 0.9), (1.0, 1.5), (0.6, 2.0), (0, 2.0)], (bx, 0, bz))
    neck = [(bx, 1.8, bz), (bx + 0.4, 9.0, bz - 0.4), (bx + 1.5, 16.0, bz + 0.4), (bx + 3.8, 19.2, bz + 2.0), (bx + 6.5, 18.4, bz + 3.8)]
    tube("lamp-neck", neck, [0.40, 0.36, 0.34, 0.32, 0.32], 12, 8)
    # Clean closed manifold hood (no top hole!)
    shade_at = (bx + 7.6, 17.0, bz + 2.8)
    hood_prof = [(0.0, 3.1), (0.95, 3.0), (2.1, 2.55), (3.6, 1.0), (4.35, 0.0), (4.20, -0.15), (3.40, 0.9), (1.85, 2.40), (0.85, 2.75), (0.0, 2.75)]
    hood = lathe("lamp-hood", hood_prof, (0, 0, 0), 36)
    hood.rotation_euler = (math.radians(-26), math.radians(-30), 0)
    hood.location = t(*shade_at)
    bpy.ops.mesh.primitive_uv_sphere_add(segments=20, ring_count=12, radius=1.05, location=t(shade_at[0] + 0.3, shade_at[1] - 0.55, shade_at[2] + 0.35))
    bpy.context.active_object.name = "lamp-bulb"
    smooth(bpy.context.active_object)

    # Pen cup + pens + case box
    lathe("pen-cup", [(0, 0), (1.45, 0), (1.5, 3.9), (1.35, 3.9), (1.3, 0.3), (0, 0.3)], (-8.8, 0, -11.0), 32)
    for dx, dz, h, name in ((-0.35, 0.2, 6.4, "pen-red"), (0.45, -0.25, 6.0, "pen-gold"), (0.05, 0.45, 5.6, "pen-pencil")):
        rod(name, (-8.8 + dx, 0.5, -11.0 + dz), (-8.8 + dx * 1.5, h, -11.0 + dz * 1.5), 0.20, 8)
    box("case-box", (-6.8, 0, -15.2), (-2.2, 3.8, -10.4), bevel=0.08)
    box("case-box-latch", (-5.1, 1.8, -10.42), (-3.9, 2.7, -10.28))

    # Tulip Turkish tea glass (ince belli) + inner spoon + saucer
    tc = (16.5, 0, -6.0)
    outer = [(0.0, 0.0), (0.83, 0.0), (0.90, 0.16), (0.79, 0.47), (0.68, 1.18), (0.64, 1.65),
             (0.73, 2.20), (0.93, 2.91), (1.04, 3.54), (1.07, 3.94)]
    inner = [(r - 0.045, h) for r, h in reversed(outer[2:])] + [(0.0, 0.24)]
    lathe("tea-glass", outer + [(1.03, 3.95)] + inner, (tc[0], 0.55, tc[2]), 48)
    level = 3.25
    liq = [(0.0, 0.28)] + [(max(0.0, r - 0.065), h) for r, h in outer[2:] if h <= level] + [(0.96, level), (0.0, level)]
    lathe("tea-liquid", liq, (tc[0], 0.55, tc[2]), 48)
    lathe("tea-saucer", [(0, 0), (1.3, 0), (1.45, 0.17), (2.0, 0.32), (2.3, 0.5), (2.38, 0.56), (2.25, 0.5), (1.8, 0.42), (0.95, 0.42), (0, 0.42)], tc, 48)
    spoon = rod("tea-spoon", (tc[0] - 0.35, 0.95, tc[2] + 0.15), (tc[0] + 1.06, 5.15, tc[2] - 0.35), 0.065, 10)
    # Apply spoon transform BEFORE scaling about tc pivot so it stays strictly inside glass
    bpy.ops.object.select_all(action="DESELECT")
    spoon.select_set(True)
    bpy.context.view_layer.objects.active = spoon
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    pivot = t(*tc)
    grow = Matrix.Translation(pivot) @ Matrix.Scale(1.45, 4) @ Matrix.Translation(-pivot)
    for nm in ("tea-glass", "tea-liquid", "tea-saucer", "tea-spoon"):
        bpy.data.objects[nm].data.transform(grow)


# --- 4. Independently Movable Envelope, Flap, Clasp & Dossier Sheet -----------

def build_envelope_and_dossier():
    # Built in envelope local space: mouth edge at z = 0, body extends to z = +11.4 (toward visitor)
    # Wait: in booth, mouth is at Dayı's side (z = -5.7) and front edge is toward visitor (+5.7).
    # So build envelope centered at (0, 0, 0) in local coords, with hinge at z = -5.7!
    W, H = 15.6, 11.4
    halfW, halfH = W / 2, H / 2

    # Plump beveled envelope body
    bm_e = bmesh.new()
    verts_top = [
        bm_e.verts.new(t(-halfW, 0.24, -halfH)), bm_e.verts.new(t(halfW, 0.24, -halfH)),
        bm_e.verts.new(t(halfW, 0.16, halfH)), bm_e.verts.new(t(-halfW, 0.16, halfH)),
    ]
    verts_bot = [
        bm_e.verts.new(t(-halfW, 0.0, -halfH)), bm_e.verts.new(t(halfW, 0.0, -halfH)),
        bm_e.verts.new(t(halfW, 0.0, halfH)), bm_e.verts.new(t(-halfW, 0.0, halfH)),
    ]
    bm_e.faces.new(list(reversed(verts_top)))
    bm_e.faces.new(verts_bot)
    for i in range(4):
        j = (i + 1) % 4
        bm_e.faces.new((verts_top[i], verts_top[j], verts_bot[j], verts_bot[i]))
    e_mesh = bpy.data.meshes.new("env-body")
    bm_e.to_mesh(e_mesh)
    bm_e.free()
    env_body = link(bpy.data.objects.new("env-body", e_mesh))
    mod = env_body.modifiers.new("bevel", "BEVEL")
    mod.width = 0.08
    mod.segments = 2
    smooth(env_body)

    # Triangular flap built with hinge strictly at local origin (0, 0, 0) so runtime pivots cleanly around X!
    bm_f = bmesh.new()
    fw, fh = halfW * 0.99, 4.6
    f_pts = [(-fw, 0.02, 0.0), (fw, 0.02, 0.0), (0.55, 0.02, fh), (-0.55, 0.02, fh)]
    vf_t = [bm_f.verts.new(t(x, y + 0.02, z)) for x, y, z in f_pts]
    vf_b = [bm_f.verts.new(t(x, y, z)) for x, y, z in f_pts]
    bm_f.faces.new(vf_t)
    bm_f.faces.new(list(reversed(vf_b)))
    for i in range(4):
        j = (i + 1) % 4
        bm_f.faces.new((vf_t[i], vf_t[j], vf_b[j], vf_b[i]))
    f_mesh = bpy.data.meshes.new("env-flap")
    bm_f.to_mesh(f_mesh)
    bm_f.free()
    smooth(link(bpy.data.objects.new("env-flap", f_mesh)))

    # Red clasp disc (centered at origin for runtime placement)
    lathe("env-clasp", [(0, 0), (0.72, 0), (0.72, 0.14), (0.30, 0.14), (0.30, 0.24), (0, 0.24)], (0, 0, 0), 32)

    # Dossier sheet (14.4 x 10.6, centered at origin, UV mapped 0..1 across X and Z)
    sw, sh = 14.4, 10.6
    bm_s = bmesh.new()
    vs = [
        bm_s.verts.new(t(-sw / 2, 0.0, -sh / 2)),
        bm_s.verts.new(t(sw / 2, 0.0, -sh / 2)),
        bm_s.verts.new(t(sw / 2, 0.0, sh / 2)),
        bm_s.verts.new(t(-sw / 2, 0.0, sh / 2)),
    ]
    bm_s.faces.new(vs)
    s_mesh = bpy.data.meshes.new("dossier-sheet")
    bm_s.to_mesh(s_mesh)
    bm_s.free()
    link(bpy.data.objects.new("dossier-sheet", s_mesh))


# --- 5. UV & Export ----------------------------------------------------------

def planar_uv(obj):
    mesh = obj.data
    if not mesh.uv_layers:
        mesh.uv_layers.new()
    uv = mesh.uv_layers.active
    co = [obj.matrix_world @ v.co for v in mesh.vertices]
    xs = [c.x for c in co]
    ys = [c.y for c in co]
    zs = [c.z for c in co]
    x0, x1 = min(xs), max(xs)
    y0, y1 = min(ys), max(ys)
    z0, z1 = min(zs), max(zs)
    # Project flat props and the horizontal counter surfaces across width and depth.
    flat_top = (z1 - z0) < 0.6 and (y1 - y0) > 2.0
    counter = obj.name in {"counter-top", "counter-lip"}
    for face in mesh.polygons:
        top_down = flat_top or (counter and abs(face.normal.z) > 0.5)
        for i in face.loop_indices:
            c = co[mesh.loops[i].vertex_index]
            u = (c.x - x0) / max(1e-6, x1 - x0)
            v = (c.y - y0) / max(1e-6, y1 - y0) if top_down else (c.z - z0) / max(1e-6, z1 - z0)
            uv.data[i].uv = (u, v)


def export_glb(out):
    meshes = [o for o in bpy.context.scene.objects if o.type == "MESH"]
    bpy.ops.object.select_all(action="DESELECT")
    for o in meshes:
        o.select_set(True)
    bpy.context.view_layer.objects.active = meshes[0]
    bpy.ops.object.convert(target="MESH")
    bpy.ops.object.transform_apply(location=True, rotation=True, scale=True)
    for o in meshes:
        o.data.name = o.name
        planar_uv(o)
        o.data.materials.clear()
    bpy.ops.export_scene.gltf(
        filepath=str(out / "booth_v2.glb"),
        export_format="GLB",
        export_yup=True,
        export_apply=True,
        export_texcoords=True,
        export_normals=True,
        export_materials="NONE",
        export_animations=False,
        export_cameras=False,
        export_lights=False,
        use_selection=True,
    )
    return len(meshes)


# --- 6. Rainy Istanbul Night Backdrop ----------------------------------------

def render_backdrop(out, samples):
    clear()
    scene = bpy.context.scene
    scene.render.engine = "CYCLES"
    scene.cycles.device = "CPU"
    scene.cycles.samples = samples
    scene.cycles.use_denoising = True
    scene.view_settings.view_transform = "AgX"
    scene.view_settings.look = "AgX - Medium High Contrast"

    world = bpy.data.worlds.new("Sky")
    world.use_nodes = True
    nt = world.node_tree
    nt.nodes.clear()
    ow = nt.nodes.new("ShaderNodeOutputWorld")
    bg = nt.nodes.new("ShaderNodeBackground")
    ramp = nt.nodes.new("ShaderNodeValToRGB")
    ramp.color_ramp.elements[0].position = 0.0
    ramp.color_ramp.elements[0].color = (0.016, 0.032, 0.078, 1.0)
    ramp.color_ramp.elements[1].position = 0.35
    ramp.color_ramp.elements[1].color = (0.004, 0.008, 0.020, 1.0)
    tc = nt.nodes.new("ShaderNodeTexCoord")
    sep = nt.nodes.new("ShaderNodeSeparateXYZ")
    nt.links.new(tc.outputs["Generated"], sep.inputs[0])
    nt.links.new(sep.outputs["Z"], ramp.inputs["Fac"])
    nt.links.new(ramp.outputs["Color"], bg.inputs["Color"])
    bg.inputs["Strength"].default_value = 1.2
    nt.links.new(bg.outputs["Background"], ow.inputs["Surface"])
    scene.world = world

    def surf(name, col, rough, bump_s=0.0):
        m = bpy.data.materials.new(name)
        m.use_nodes = True
        bsdf = m.node_tree.nodes["Principled BSDF"]
        bsdf.inputs["Base Color"].default_value = (*col, 1)
        bsdf.inputs["Roughness"].default_value = rough
        if bump_s > 0:
            noise = m.node_tree.nodes.new("ShaderNodeTexNoise")
            noise.inputs["Scale"].default_value = 22.0
            noise.inputs["Detail"].default_value = 6.0
            bump = m.node_tree.nodes.new("ShaderNodeBump")
            bump.inputs["Strength"].default_value = bump_s
            m.node_tree.links.new(noise.outputs["Fac"], bump.inputs["Height"])
            m.node_tree.links.new(bump.outputs["Normal"], bsdf.inputs["Normal"])
        return m

    def emit(name, col, strg):
        m = bpy.data.materials.new(name)
        m.use_nodes = True
        nt_e = m.node_tree
        nt_e.nodes.clear()
        om = nt_e.nodes.new("ShaderNodeOutputMaterial")
        em = nt_e.nodes.new("ShaderNodeEmission")
        em.inputs["Color"].default_value = (*col, 1)
        em.inputs["Strength"].default_value = strg
        nt_e.links.new(em.outputs[0], om.inputs["Surface"])
        return m

    wet = surf("wet", (0.015, 0.018, 0.025), 0.14, 0.12)
    stone = surf("stone", (0.024, 0.026, 0.034), 0.72)
    water = surf("water", (0.004, 0.008, 0.018), 0.07, 0.08)
    shore = surf("shore", (0.006, 0.009, 0.022), 0.9)
    warm = emit("lamp", (1.0, 0.58, 0.22), 55)
    win = emit("win", (1.0, 0.56, 0.22), 8.0)
    far = emit("far", (1.0, 0.65, 0.30), 28)

    bpy.ops.mesh.primitive_plane_add(size=1, location=(-60, 200, 0))
    g = bpy.context.active_object
    g.scale = (140, 420, 1)
    g.data.materials.append(wet)

    bpy.ops.mesh.primitive_plane_add(size=1, location=(170, 400, -0.5))
    s = bpy.context.active_object
    s.scale = (340, 800, 1)
    s.data.materials.append(water)

    rng = random.Random(21)
    for i in range(14):
        y = 40 + i * 42
        x = 10 + i * 1.5
        bpy.ops.mesh.primitive_cylinder_add(radius=0.25, depth=13, location=(x, y, 6.5))
        bpy.context.active_object.data.materials.append(stone)
        bpy.ops.mesh.primitive_uv_sphere_add(radius=0.75, location=(x, y, 13.4))
        bpy.context.active_object.data.materials.append(warm)
    for i in range(10):
        y = 30 + i * 70
        w, h = rng.uniform(30, 50), rng.uniform(30, 70)
        bpy.ops.mesh.primitive_cube_add(size=1, location=(-40 - w / 2, y, h / 2))
        b = bpy.context.active_object
        b.scale = (w, 50, h)
        b.data.materials.append(stone)
        for _ in range(rng.randint(3, 6)):
            bpy.ops.mesh.primitive_plane_add(size=1, location=(-39.8, y + rng.uniform(-18, 18), rng.uniform(6, h - 6)), rotation=(0, math.radians(90), 0))
            p = bpy.context.active_object
            p.scale = (4.8, 3.2, 1)
            p.data.materials.append(win)

    bpy.ops.mesh.primitive_cube_add(size=1, location=(260, 900, 6))
    r = bpy.context.active_object
    r.scale = (450, 30, 14)
    r.data.materials.append(shore)
    mx, my = 275, 895
    bpy.ops.mesh.primitive_uv_sphere_add(radius=24, location=(mx, my, 21))
    bpy.context.active_object.data.materials.append(shore)
    for sx in (-19, 19):
        bpy.ops.mesh.primitive_uv_sphere_add(radius=13, location=(mx + sx, my, 16))
        bpy.context.active_object.data.materials.append(shore)
    for m_off, mh in ((-36, 62), (-23, 55), (23, 55), (36, 62)):
        bpy.ops.mesh.primitive_cylinder_add(radius=1.1, depth=mh, location=(mx + m_off, my, mh / 2))
        bpy.context.active_object.data.materials.append(shore)
        bpy.ops.mesh.primitive_uv_sphere_add(radius=0.85, location=(mx + m_off, my, mh * 0.68))
        bpy.context.active_object.data.materials.append(far)
    for _ in range(180):
        bpy.ops.mesh.primitive_uv_sphere_add(radius=rng.uniform(0.45, 1.15), location=(rng.uniform(110, 440), 880, rng.uniform(1.5, 16)))
        bpy.context.active_object.data.materials.append(far)

    cam = bpy.data.objects.new("cam", bpy.data.cameras.new("cam"))
    scene.collection.objects.link(cam)
    cam.data.lens = 24
    cam.location = (40, -40, 16)
    cam.rotation_euler = (math.radians(88), 0, 0)
    scene.camera = cam
    scene.render.resolution_x, scene.render.resolution_y = 2400, 1080
    scene.render.filepath = str(out / "rain_backdrop_v2.png")
    bpy.ops.render.render(write_still=True)


def main():
    out, samples, skip_backdrop = parse_args()
    out.mkdir(parents=True, exist_ok=True)
    clear()
    build_booth()
    build_dayi()
    build_props()
    build_envelope_and_dossier()
    bpy.ops.wm.save_as_mainfile(filepath=str(out / "dayi_booth_v2.blend"))
    count = export_glb(out)
    print(f"EXPORTED booth_v2.glb meshes={count}", flush=True)
    if not skip_backdrop:
        render_backdrop(out, samples)


if __name__ == "__main__":
    main()
