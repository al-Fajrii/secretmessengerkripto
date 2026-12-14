"""NumPy-accelerated LSB steganography engine for lossless PNG images."""

from __future__ import annotations

import struct

import numpy as np
from PIL import Image

HEADER_SIZE_BYTES = 4  # 32-bit unsigned big-endian payload length


def _normalize_image(image: Image.Image) -> Image.Image:
    """Convert image to RGB or RGBA uint8-compatible mode without losing alpha."""
    if image.mode in ("RGB", "RGBA"):
        return image
    if "A" in image.getbands():
        return image.convert("RGBA")
    return image.convert("RGB")


def calculate_capacity_bytes(image: Image.Image) -> int:
    """Return the maximum payload size in bytes that can be hidden using 1-bit LSB."""
    normalized = _normalize_image(image)
    channels = len(normalized.getbands())
    total_subpixels = normalized.width * normalized.height * channels
    usable_bytes = (total_subpixels // 8) - HEADER_SIZE_BYTES
    return max(0, usable_bytes)


def embed_payload(image: Image.Image, payload: bytes) -> Image.Image:
    """Embed binary payload into the least significant bits of the image."""
    if not payload:
        raise ValueError("Payload tidak boleh kosong.")

    normalized = _normalize_image(image)
    max_bytes = calculate_capacity_bytes(normalized)
    if len(payload) > max_bytes:
        raise ValueError(
            f"Ukuran payload ({len(payload)} byte) melebihi kapasitas gambar ({max_bytes} byte)."
        )

    framed_data = struct.pack(">I", len(payload)) + payload
    bits = np.unpackbits(np.frombuffer(framed_data, dtype=np.uint8))

    pixels = np.array(normalized, dtype=np.uint8)
    flat_pixels = pixels.reshape(-1).copy()

    num_bits = bits.size
    flat_pixels[:num_bits] = (flat_pixels[:num_bits] & np.uint8(0xFE)) | bits

    stego_pixels = flat_pixels.reshape(pixels.shape)
    return Image.fromarray(stego_pixels, mode=normalized.mode)


def extract_payload(image: Image.Image) -> bytes:
    """Extract binary payload from the least significant bits of a stego image."""
    normalized = _normalize_image(image)
    pixels = np.array(normalized, dtype=np.uint8)
    flat_pixels = pixels.reshape(-1)

    header_bits_count = HEADER_SIZE_BYTES * 8
    if flat_pixels.size < header_bits_count:
        raise ValueError("Gambar terlalu kecil untuk menyimpan header steganografi.")

    header_bits = flat_pixels[:header_bits_count] & np.uint8(1)
    header_bytes = np.packbits(header_bits).tobytes()
    (payload_length,) = struct.unpack(">I", header_bytes)

    max_bytes = calculate_capacity_bytes(normalized)
    if payload_length == 0 or payload_length > max_bytes:
        raise ValueError(
            "Tidak ditemukan pesan tersembunyi yang valid pada gambar ini."
        )

    total_bits_needed = (HEADER_SIZE_BYTES + payload_length) * 8
    payload_bits = flat_pixels[header_bits_count:total_bits_needed] & np.uint8(1)
    return np.packbits(payload_bits).tobytes()
