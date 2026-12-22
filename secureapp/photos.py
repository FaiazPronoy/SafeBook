"""Photos on posts.

A photo is opened with Pillow and saved again, smaller, from its pixels alone.
That drops the EXIF block (camera, time, GPS), and the comments and colour
profile Pillow would otherwise carry over. The clean copy is then
sealed with the post's own key in keyring.py, so whoever can read the post
can see the photo and nobody else can.
"""
import io

from PIL import Image, ImageOps, UnidentifiedImageError

MAX_BYTES = 4 * 1024 * 1024
MAX_SIDE = 1600
MAX_PIXELS = 50_000_000     # a 4 MB file can unpack to far more than this
ALLOWED = {"JPEG", "PNG", "WEBP"}
CONTENT_TYPES = {"image/jpeg", "image/png"}


class PhotoError(ValueError):
    pass


def clean_photo(upload):
    """(bytes, content type) of a resized copy with no metadata in it."""
    if upload.size > MAX_BYTES:
        raise PhotoError("Photos can be up to 4 MB.")
    try:
        img = Image.open(upload)
        kind = img.format
        if kind not in ALLOWED:
            raise PhotoError("Use a JPEG, PNG or WebP photo.")
        if img.width * img.height > MAX_PIXELS:     # known before anything is unpacked
            raise PhotoError("That photo is too large. Try one under 50 megapixels.")
        img.draft("RGB", (MAX_SIDE, MAX_SIDE))      # a JPEG can be unpacked at a smaller size
        img.load()
    except Image.DecompressionBombError:
        raise PhotoError("That photo is too large. Try one under 50 megapixels.")
    except (UnidentifiedImageError, OSError, SyntaxError):
        raise PhotoError("That file is not a photo SafeBook can use. Try a JPEG, PNG or WebP.")

    # turn it the right way up before the EXIF orientation tag is thrown away
    img = ImageOps.exif_transpose(img)
    mode = "RGBA" if kind == "PNG" and img.has_transparency_data else "RGB"
    if img.mode != mode:
        img = img.convert(mode)
    img.thumbnail((MAX_SIDE, MAX_SIDE))
    img.info = {}
    out = io.BytesIO()
    if kind == "PNG":
        img.save(out, "PNG")
        return out.getvalue(), "image/png"
    img.save(out, "JPEG", quality=85)
    return out.getvalue(), "image/jpeg"
