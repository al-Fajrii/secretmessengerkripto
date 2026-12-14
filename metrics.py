"""Image quality and steganography capacity metrics using NumPy."""

from __future__ import annotations

from typing import Dict

import numpy as np
from PIL import Image

from stego_engine import calculate_capacity_bytes


def _align_images(original: Image.Image, stego: Image.Image) -> tuple[np.ndarray, np.ndarray]:
    """Ensure both images share the same dimensions and channel mode."""
    target_mode = stego.mode if stego.mode in ("RGB", "RGBA") else "RGB"
    orig_aligned = original.convert(target_mode)
    stego_aligned = stego.convert(target_mode)

    if orig_aligned.size != stego_aligned.size:
        raise ValueError(
            f"Dimensi gambar tidak sama: asli {orig_aligned.size} vs stego {stego_aligned.size}."
        )

    return (
        np.asarray(orig_aligned, dtype=np.float64),
        np.asarray(stego_aligned, dtype=np.float64),
    )


def calculate_mse(original: Image.Image, stego: Image.Image) -> float:
    """Calculate Mean Squared Error (MSE) between original and stego images."""
    orig_arr, stego_arr = _align_images(original, stego)
    diff = orig_arr - stego_arr
    return float(np.mean(diff * diff))


def calculate_psnr(original: Image.Image, stego: Image.Image) -> float:
    """Calculate Peak Signal-to-Noise Ratio (PSNR) in decibels (dB)."""
    mse = calculate_mse(original, stego)
    if mse == 0.0:
        return float("inf")
    max_pixel = 255.0
    return float(10.0 * np.log10((max_pixel * max_pixel) / mse))


def get_image_capacity_info(
    image: Image.Image,
    payload_size_bytes: int = 0,
) -> Dict[str, float | int | str]:
    """Return resolution, channel count, max byte capacity, and utilization percentage."""
    mode = image.mode if image.mode in ("RGB", "RGBA") else ("RGBA" if "A" in image.getbands() else "RGB")
    channels = len(mode)
    max_bytes = calculate_capacity_bytes(image)
    utilization_pct = (payload_size_bytes / max_bytes * 100.0) if max_bytes > 0 else 0.0

    return {
        "width": image.width,
        "height": image.height,
        "mode": mode,
        "channels": channels,
        "max_bytes": max_bytes,
        "used_bytes": payload_size_bytes,
        "utilization_pct": utilization_pct,
    }
