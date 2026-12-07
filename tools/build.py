# -*- coding: utf-8 -*-
"""
WPAV build helper.

  python build.py signatures   encode tools/signatures_src.py -> wpav/data/signatures.json
  python build.py images       logo crops for the admin header, e-mails and the menu
  python build.py manifest     sha256 of every plugin file -> wpav/data/manifest.json
  python build.py zip          dist/wpav-<version>.zip (runs signatures + manifest first)
  python build.py all          everything
"""
import base64
import hashlib
import io
import json
import os
import re
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PLUGIN = os.path.join(ROOT, "wpav")
DIST = os.path.join(ROOT, "dist")


def plugin_version():
    with io.open(os.path.join(PLUGIN, "wpav.php"), encoding="utf-8") as fh:
        m = re.search(r"define\(\s*'WPAV_VERSION',\s*'([^']+)'", fh.read())
    return m.group(1) if m else "0.0.0"


def build_signatures():
    sys.path.insert(0, HERE)
    import signatures_src as src  # noqa: E402

    seen = set()
    out = []
    for sig in src.SIGNATURES:
        if sig["id"] in seen:
            raise SystemExit("duplicate signature id " + sig["id"])
        seen.add(sig["id"])
        pattern = sig["p"]
        if not pattern.startswith("~") or pattern.count("~") != 2:
            raise SystemExit("bad delimiter in " + sig["id"])
        out.append({
            "id": sig["id"],
            "name": sig["name"],
            "sev": sig["sev"],
            "score": int(sig["score"]),
            "auto": int(sig.get("auto", 0)),
            "t": sig["t"],
            "p": base64.b64encode(pattern.encode("utf-8")).decode("ascii"),
        })
    data = {"version": src.VERSION, "count": len(out), "signatures": out}
    os.makedirs(os.path.join(PLUGIN, "data"), exist_ok=True)
    with io.open(os.path.join(PLUGIN, "data", "signatures.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    print("signatures: %d written" % len(out))


def iter_plugin_files():
    for base, dirs, files in os.walk(PLUGIN):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            if name.startswith("."):
                continue
            full = os.path.join(base, name)
            rel = os.path.relpath(full, PLUGIN).replace(os.sep, "/")
            yield rel, full


def build_manifest():
    files = {}
    for rel, full in iter_plugin_files():
        if rel == "data/manifest.json":
            continue
        with open(full, "rb") as fh:
            data = fh.read()
        if rel.endswith((".php", ".js", ".css", ".json", ".txt", ".md", ".svg", ".pot")):
            # Same hash on Windows and Linux checkouts.
            data = data.replace(b"\r\n", b"\n")
            with open(full, "wb") as fh:
                fh.write(data)
        files[rel] = hashlib.sha256(data).hexdigest()
    manifest = {"version": plugin_version(), "files": files}
    with io.open(os.path.join(PLUGIN, "data", "manifest.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("manifest: %d files" % len(files))


LOGO_ARTWORK = os.path.join(ROOT, "assets", "images", "AppOne Antivirus AI Protection.png")


def build_images():
    """Logo, e-mail logo and shield icons from the artwork in assets/images.

    The artwork is the shield on the left and the name on the right, on a white
    background. Only the white around the artwork becomes transparent; white
    lettering on the coloured bars stays white.
    """
    try:
        import numpy as np
        from PIL import Image
        from scipy import ndimage
    except ImportError:
        raise SystemExit("images: needs Pillow, NumPy and SciPy (pip install pillow numpy scipy)")

    out_dir = os.path.join(PLUGIN, "assets", "images")
    os.makedirs(out_dir, exist_ok=True)
    rgb = np.asarray(Image.open(LOGO_ARTWORK).convert("RGB"))
    h, w = rgb.shape[:2]
    low = rgb.min(axis=2).astype(np.int32)  # 255 = white

    # Trim the white margin around the artwork.
    ys, xs = np.nonzero(low <= 245)
    box = tuple(int(v) for v in (max(0, xs.min() - 8), max(0, ys.min() - 8), min(w, xs.max() + 9), min(h, ys.max() + 9)))
    print("artwork box", box)

    # Background: the near-white pixels connected to the edge of the picture.
    # They fade into transparency (smooth anti-aliased edges); the rest is opaque.
    near_white, _ = ndimage.label(low > 235)
    edge = np.unique(np.concatenate([near_white[0], near_white[-1], near_white[:, 0], near_white[:, -1]]))
    background = np.isin(near_white, edge[edge > 0])
    alpha = np.where(background, np.clip((255 - low) * 255 // 20, 0, 255), 255).astype(np.uint8)

    def fit(im, max_w, max_h):
        im = im.copy()
        im.thumbnail((max_w, max_h), Image.LANCZOS)
        return im

    logo = fit(Image.fromarray(np.dstack([rgb, alpha])).crop(box), 640, 200)
    logo.save(os.path.join(out_dir, "logo.png"), optimize=True)
    # E-mails: on white (mail clients), with a 128-colour palette: it looks the
    # same at a third of the size (it is embedded in every alert e-mail).
    email = fit(Image.fromarray(rgb).crop(box), 360, 120)
    email = email.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    email.save(os.path.join(out_dir, "logo-email.png"), optimize=True)

    # Shield: the biggest clearly coloured shape. It does not touch the name, so
    # it is cut out with a few pixels of its glow and nothing of the lettering.
    strong = low <= 200
    shapes, count = ndimage.label(strong, structure=np.ones((3, 3)))
    sizes = ndimage.sum(strong, shapes, range(1, count + 1))
    shield = ndimage.binary_fill_holes(shapes == int(np.argmax(sizes)) + 1)
    if np.nonzero(shield.any(axis=0))[0].max() > w // 2:
        raise SystemExit("images: the biggest shape is not the shield on the left; check the artwork")
    keep = np.clip((12 - ndimage.distance_transform_edt(~shield)) / 4, 0, 1)
    keep[ndimage.binary_dilation(strong & ~shield, iterations=2)] = 0
    shield_alpha = (alpha * keep).astype(np.uint8)
    ys, xs = np.nonzero(shield_alpha)
    part = Image.fromarray(np.dstack([rgb, shield_alpha])).crop((xs.min(), ys.min(), xs.max() + 1, ys.max() + 1))
    side = max(part.size)
    square = Image.new("RGBA", (side, side), (255, 255, 255, 0))
    square.paste(part, ((side - part.size[0]) // 2, (side - part.size[1]) // 2))
    fit(square, 256, 256).save(os.path.join(out_dir, "shield.png"), optimize=True)
    fit(square, 64, 64).save(os.path.join(out_dir, "shield-64.png"), optimize=True)
    print("images written to", out_dir, "- logo", logo.size, "e-mail logo", email.size)


def build_zip():
    version = plugin_version()
    os.makedirs(DIST, exist_ok=True)
    target = os.path.join(DIST, "wpav-%s.zip" % version)
    if os.path.exists(target):
        os.remove(target)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, full in iter_plugin_files():
            zf.write(full, "wpav/" + rel)
    print("zip:", target, os.path.getsize(target), "bytes")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "all"
    if cmd in ("signatures", "all", "zip"):
        build_signatures()
    if cmd in ("images", "all"):
        build_images()
    if cmd in ("manifest", "all", "zip"):
        build_manifest()
    if cmd in ("zip", "all"):
        build_zip()
