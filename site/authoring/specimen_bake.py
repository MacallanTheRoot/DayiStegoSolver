"""Bake the paper grain and contact shadow used by ../specimen-3d.js.

Run with Blender 4.5 LTS (see README.md in this directory):

    blender -b --factory-startup -noaudio --python site/authoring/specimen_bake.py -- OUTPUT_DIR

The sheet matches the runtime page: 14.875 x 11 in continuous-form paper whose
right edge curls up from x = 11.2 in. Blender units are inches. Runtime x maps
to Blender x and runtime z (down the page) to Blender -y.
"""

import math
import sys
from pathlib import Path

import bpy
import numpy as np

PAGE_W, PAGE_H = 14.875, 11.0
CURL_START = 11.2
MARGIN = 1.0
SHADOW_SIZE = (1024, round(1024 * (PAGE_H + 2 * MARGIN) / (PAGE_W + 2 * MARGIN)))
GRAIN_SIZE = 512


def curl(x):
    if x <= CURL_START:
        return 0.0
    return 0.42 * ((x - CURL_START) / (PAGE_W - CURL_START)) ** 2.2


def reset():
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    scene.render.engine = "CYCLES"
    scene.cycles.device = "CPU"
    scene.cycles.samples = 96
    scene.cycles.use_denoising = True
    scene.render.film_transparent = True
    scene.view_settings.view_transform = "Standard"
    return scene


def ortho_camera(scene, center, scale, height=20.0):
    data = bpy.data.cameras.new("camera")
    data.type = "ORTHO"
    data.ortho_scale = scale
    camera = bpy.data.objects.new("camera", data)
    camera.location = (center[0], center[1], height)
    scene.collection.objects.link(camera)
    scene.camera = camera


def sheet():
    columns, rows = 120, 8
    vertices, faces = [], []
    for j in range(rows + 1):
        for i in range(columns + 1):
            x = PAGE_W * i / columns
            vertices.append((x, -PAGE_H * j / rows, curl(x)))
    for j in range(rows):
        for i in range(columns):
            a = j * (columns + 1) + i
            faces.append((a, a + 1, a + columns + 2, a + columns + 1))
    mesh = bpy.data.meshes.new("sheet")
    mesh.from_pydata(vertices, [], faces)
    obj = bpy.data.objects.new("sheet", mesh)
    bpy.context.scene.collection.objects.link(obj)
    solidify = obj.modifiers.new("thickness", "SOLIDIFY")
    solidify.thickness = 0.004
    obj.visible_camera = False
    return obj


def bake_contact(out):
    scene = reset()
    scene.render.resolution_x, scene.render.resolution_y = SHADOW_SIZE
    world = bpy.data.worlds.new("world")
    world.color = (1, 1, 1)
    scene.world = world
    world.use_nodes = True
    world.node_tree.nodes["Background"].inputs["Strength"].default_value = 0.6
    sheet()
    bpy.ops.mesh.primitive_plane_add(size=60, location=(PAGE_W / 2, -PAGE_H / 2, -0.002))
    bpy.context.object.is_shadow_catcher = True
    # Soft key from the same side as the runtime spot light.
    light = bpy.data.lights.new("key", "AREA")
    light.energy = 2500
    light.size = 6
    key = bpy.data.objects.new("key", light)
    key.location = (-1.6, 1.2, 5.2)
    key.rotation_euler = (math.radians(35), math.radians(-40), 0)
    scene.collection.objects.link(key)
    ortho_camera(scene, (PAGE_W / 2, -PAGE_H / 2), PAGE_W + 2 * MARGIN)
    path = out / "contact-render.png"
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.render.filepath = str(path)
    bpy.ops.render.render(write_still=True)
    image = bpy.data.images.load(str(path))
    pixels = np.array(image.pixels[:], dtype=np.float32).reshape(image.size[1], image.size[0], 4)
    cast = pixels[..., 3]
    footprint = (cast > 0.98).astype(np.float32)
    pixels_per_inch = SHADOW_SIZE[0] / (PAGE_W + 2 * MARGIN)
    # A tight occlusion skirt where the sheet meets the desk, plus the
    # softer shadow cast by the curled edge.
    skirt = 0.75 * blur(footprint, 0.06 * pixels_per_inch) + 0.35 * blur(footprint, 0.32 * pixels_per_inch)
    alpha = np.clip(np.maximum(skirt, blur(cast, 0.08 * pixels_per_inch) * 0.9), 0, 1)
    save_gray(alpha, out / "contact-shadow.png")


def periodic_noise(nodes, links, coordinate, radius_u, radius_v, scale, detail):
    """4D noise sampled on a torus, so the tile repeats without a seam."""
    split = nodes.new("ShaderNodeSeparateXYZ")
    links.new(coordinate.outputs["Generated"], split.inputs["Vector"])
    parts = []
    for axis, radius in (("X", radius_u), ("Y", radius_v)):
        angle = nodes.new("ShaderNodeMath")
        angle.operation = "MULTIPLY"
        angle.inputs[1].default_value = 2 * math.pi
        links.new(split.outputs[axis], angle.inputs[0])
        for operation in ("COSINE", "SINE"):
            trig = nodes.new("ShaderNodeMath")
            trig.operation = operation
            links.new(angle.outputs[0], trig.inputs[0])
            scaled = nodes.new("ShaderNodeMath")
            scaled.operation = "MULTIPLY"
            scaled.inputs[1].default_value = radius
            links.new(trig.outputs[0], scaled.inputs[0])
            parts.append(scaled)
    vector = nodes.new("ShaderNodeCombineXYZ")
    for index in range(3):
        links.new(parts[index].outputs[0], vector.inputs[index])
    noise = nodes.new("ShaderNodeTexNoise")
    noise.noise_dimensions = "4D"
    noise.inputs["Scale"].default_value = scale
    noise.inputs["Detail"].default_value = detail
    links.new(vector.outputs["Vector"], noise.inputs["Vector"])
    links.new(parts[3].outputs[0], noise.inputs["W"])
    return noise


def bake_grain(out):
    scene = reset()
    scene.render.film_transparent = False
    scene.render.resolution_x = scene.render.resolution_y = GRAIN_SIZE
    bpy.ops.mesh.primitive_plane_add(size=1, location=(0, 0, 0))
    plane = bpy.context.object
    material = bpy.data.materials.new("grain")
    material.use_nodes = True
    nodes, links = material.node_tree.nodes, material.node_tree.links
    nodes.clear()
    output = nodes.new("ShaderNodeOutputMaterial")
    emission = nodes.new("ShaderNodeEmission")
    coordinate = nodes.new("ShaderNodeTexCoord")
    # Fibres run mostly along the sheet; the finer noise is the paper tooth.
    fibres = periodic_noise(nodes, links, coordinate, 0.35, 1.6, 4.0, 6.0)
    tooth = periodic_noise(nodes, links, coordinate, 1.2, 1.2, 28.0, 2.0)
    mix = nodes.new("ShaderNodeMix")
    mix.data_type = "FLOAT"
    mix.inputs["Factor"].default_value = 0.45
    links.new(fibres.outputs["Fac"], mix.inputs["A"])
    links.new(tooth.outputs["Fac"], mix.inputs["B"])
    links.new(mix.outputs["Result"], emission.inputs["Strength"])
    links.new(emission.outputs["Emission"], output.inputs["Surface"])
    plane.data.materials.append(material)
    scene.cycles.samples = 16
    scene.cycles.filter_width = 0.01  # no filtering across the tile edge
    ortho_camera(scene, (0, 0), 1.0, height=2.0)
    path = out / "grain-render.png"
    scene.render.filepath = str(path)
    bpy.ops.render.render(write_still=True)
    image = bpy.data.images.load(str(path))
    pixels = np.array(image.pixels[:], dtype=np.float32).reshape(GRAIN_SIZE, GRAIN_SIZE, 4)
    value = pixels[..., 0]
    low, high = np.percentile(value, (1, 99))
    value = np.clip((value - low) / (high - low), 0, 1)
    # A quiet grain around 0.9, multiplied over the paper colour.
    save_gray(0.8 + 0.2 * value, out / "paper-grain.png")


def blur(values, sigma):
    radius = int(3 * sigma)
    kernel = np.exp(-0.5 * (np.arange(-radius, radius + 1) / sigma) ** 2)
    kernel /= kernel.sum()
    padded = np.pad(values, radius, mode="edge")
    rows = np.apply_along_axis(lambda line: np.convolve(line, kernel, mode="valid"), 1, padded)
    return np.apply_along_axis(lambda line: np.convolve(line, kernel, mode="valid"), 0, rows)


def save_gray(values, path):
    height, width = values.shape
    image = bpy.data.images.new(path.stem, width=width, height=height, alpha=False)
    rgba = np.ones((height, width, 4), dtype=np.float32)
    rgba[..., 0] = rgba[..., 1] = rgba[..., 2] = values
    image.pixels.foreach_set(rgba.ravel())
    image.filepath_raw = str(path)
    image.file_format = "PNG"
    image.save()


def main():
    out = Path(sys.argv[sys.argv.index("--") + 1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    bake_contact(out)
    bake_grain(out)


if __name__ == "__main__":
    main()
