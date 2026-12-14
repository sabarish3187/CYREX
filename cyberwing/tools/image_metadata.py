"""
Image metadata extraction for forensic analysis.
Detects AI-generator signatures, metadata stripping, and EXIF anomalies.
Fully offline — uses Pillow only (no network calls).
"""

from pathlib import Path
from typing import Any, Dict, List

# Known AI tool signatures found in EXIF/metadata fields
AI_TOOL_SIGNATURES = [
    "midjourney", "dall-e", "dalle", "stable diffusion", "stability ai",
    "openai", "deepai", "runway", "firefly", "adobe firefly",
    "bing image creator", "copilot", "leonardo ai", "playground ai",
    "nightcafe", "artbreeder", "craiyon", "bluewillow", "ideogram",
    "flux", "comfyui", "automatic1111", "invoke ai", "fooocus",
    "civitai", "tensor.art", "dreamstudio", "getimg.ai",
]

# Fields that real cameras typically populate
CAMERA_EXIF_FIELDS = [
    "Make", "Model", "LensModel", "FocalLength", "ExposureTime",
    "FNumber", "ISOSpeedRatings", "Flash", "WhiteBalance",
]


def extract_image_metadata(image_path: str) -> Dict[str, Any]:
    """
    Extract EXIF and file metadata from an image.
    Flags AI-generation indicators and metadata anomalies.
    """
    path = Path(image_path)
    if not path.exists():
        return {"error": f"File not found: {image_path}", "flags": []}

    result: Dict[str, Any] = {
        "filename": path.name,
        "file_size_bytes": path.stat().st_size,
        "format": path.suffix.lower().lstrip("."),
        "exif": {},
        "flags": [],
        "ai_signatures_found": [],
        "has_camera_info": False,
        "has_gps": False,
        "software": None,
        "dimensions": None,
    }

    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS
    except ImportError:
        result["flags"].append("Pillow not installed — metadata extraction skipped")
        return result

    try:
        img = Image.open(path)
        result["dimensions"] = {"width": img.width, "height": img.height}
        result["color_mode"] = img.mode

        # Extract EXIF data
        exif_data = {}
        raw_exif = img.getexif()
        if raw_exif:
            for tag_id, value in raw_exif.items():
                tag_name = TAGS.get(tag_id, str(tag_id))
                # Convert bytes to string for JSON serialization
                if isinstance(value, bytes):
                    try:
                        value = value.decode("utf-8", errors="replace")
                    except Exception:
                        value = str(value)
                exif_data[tag_name] = str(value)

        result["exif"] = exif_data

        # Check for camera info
        camera_fields_present = [f for f in CAMERA_EXIF_FIELDS if f in exif_data]
        result["has_camera_info"] = len(camera_fields_present) >= 3

        # Check for GPS
        gps_ifd = raw_exif.get_ifd(0x8825) if raw_exif else {}
        result["has_gps"] = bool(gps_ifd)

        # Extract software field
        software = exif_data.get("Software", "")
        result["software"] = software if software else None

        # Check all text fields for AI tool signatures
        all_text = " ".join(str(v) for v in exif_data.values()).lower()
        # Also check PNG text chunks
        if hasattr(img, "info") and isinstance(img.info, dict):
            for key, val in img.info.items():
                all_text += f" {key} {val}".lower()
                # PNG generators often embed info in "parameters" or "Comment"
                if key.lower() in ("parameters", "comment", "description", "prompt"):
                    result["flags"].append(f"PNG metadata field '{key}' found — may contain generation parameters")

        for sig in AI_TOOL_SIGNATURES:
            if sig in all_text:
                result["ai_signatures_found"].append(sig)

        # Flag analysis
        if result["ai_signatures_found"]:
            result["flags"].append(
                f"AI tool signature detected: {', '.join(result['ai_signatures_found'])}"
            )

        if not exif_data or len(exif_data) < 3:
            result["flags"].append(
                "Minimal or no EXIF metadata — common with AI-generated or heavily processed images"
            )

        if not result["has_camera_info"]:
            result["flags"].append(
                "No camera/lens information — image was not taken by a physical camera"
            )

        if not result["has_gps"]:
            result["flags"].append("No GPS coordinates present")

        # Check for suspicious dimensions (AI models output specific sizes)
        w, h = img.width, img.height
        ai_common_sizes = [
            (512, 512), (768, 768), (1024, 1024), (1024, 1792), (1792, 1024),
            (896, 1152), (1152, 896), (512, 768), (768, 512),
            (1024, 576), (576, 1024), (2048, 2048),
        ]
        if (w, h) in ai_common_sizes:
            result["flags"].append(
                f"Image dimensions {w}x{h} match common AI generation output sizes"
            )

        img.close()

    except Exception as e:
        result["flags"].append(f"Error reading image: {e}")

    return result
