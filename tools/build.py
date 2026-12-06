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


def build_images():
    from PIL import Image  # noqa: E402

    src_path = os.path.join(ROOT, "assets", "images", "AI-Powered WordPress Antivirus Shield.png")
    out_dir = os.path.join(PLUGIN, "assets", "images")
    os.makedirs(out_dir, exist_ok=True)
    img = Image.open(src_path).convert("RGBA")

    # Trim the white margin around the artwork.
    px = img.load()
    w, h = img.size
    def is_bg(p):
        return p[3] < 10 or (p[0] > 245 and p[1] > 245 and p[2] > 245)
    xs, ys = [], []
    step = 2
    for y in range(0, h, step):
        for x in range(0, w, step):
            if not is_bg(px[x, y]):
                xs.append(x)
                ys.append(y)
    box = (max(0, min(xs) - 8), max(0, min(ys) - 8), min(w, max(xs) + 9), min(h, max(ys) + 9))
    art = img.crop(box)
    print("artwork box", box, "size", art.size)

    def make_transparent(im):
        im = im.copy()
        data = im.load()
        for y in range(im.size[1]):
            for x in range(im.size[0]):
                r, g, b, a = data[x, y]
                m = min(r, g, b)
                if m > 235:
                    # Fade near-white pixels into transparency (smooth anti-aliased edge).
                    alpha = int(max(0, min(255, (255 - m) * 255 / 20)))
                    data[x, y] = (r, g, b, min(a, alpha))
        return im

    def fit(im, max_w, max_h):
        im = im.copy()
        im.thumbnail((max_w, max_h), Image.LANCZOS)
        return im

    full = make_transparent(art)
    fit(full, 640, 200).save(os.path.join(out_dir, "logo.png"), optimize=True)
    # E-mails: white background is fine (mail clients), 360 px wide max.
    email = art.copy().convert("RGB")
    email = fit(email, 360, 120)
    # 128-colour palette: looks the same, a third of the size (it is embedded
    # in every alert e-mail).
    email = email.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.FLOYDSTEINBERG)
    email.save(os.path.join(out_dir, "logo-email.png"), optimize=True)

    # Shield: the left-most square-ish part of the artwork when the logo is wide.
    aw, ah = art.size
    if aw > ah * 1.4:
        # The shield ends at about 42 % of the width, before the "WordPress" text.
        cut = int(aw * 0.425)
        part = art.crop((0, 0, cut, ah))
        side = max(cut, ah)
        shield = Image.new("RGBA", (side, side), (255, 255, 255, 255))
        shield.paste(part, ((side - cut) // 2, (side - ah) // 2))
    else:
        shield = art
    shield = make_transparent(shield)
    fit(shield, 256, 256).save(os.path.join(out_dir, "shield.png"), optimize=True)
    fit(shield, 64, 64).save(os.path.join(out_dir, "shield-64.png"), optimize=True)
    print("images written to", out_dir)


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
