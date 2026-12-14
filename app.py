"""Streamlit web interface for Secret Image Messenger."""

from __future__ import annotations

import io
import math

import streamlit as st
from PIL import Image

from crypto_engine import decrypt_message, encrypt_message
from metrics import calculate_mse, calculate_psnr, get_image_capacity_info
from stego_engine import embed_payload, extract_payload

st.set_page_config(
    page_title="Secret Image Messenger",
    page_icon="🔐",
    layout="wide",
)


def _image_to_png_bytes(image: Image.Image) -> bytes:
    """Serialize a PIL Image into lossless PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


def main() -> None:
    st.title("🔐 Secret Image Messenger")
    st.caption(
        "Enkripsi pesan rahasia dengan **AES-GCM (PBKDF2-HMAC-SHA256)** "
        "dan sisipkan ke dalam gambar PNG menggunakan **LSB Steganography** berbasis NumPy."
    )

    tab_encode, tab_decode = st.tabs(["📥 Sisipkan Pesan (Encode)", "📤 Ekstrak Pesan (Decode)"])

    with tab_encode:
        uploaded_cover = st.file_uploader(
            "Unggah Gambar Cover (PNG disarankan, format lain akan dikonversi ke PNG lossless)",
            type=["png", "jpg", "jpeg", "bmp"],
            key="encode_uploader",
        )

        if uploaded_cover is not None:
            cover_image = Image.open(uploaded_cover)
            cap_info = get_image_capacity_info(cover_image)

            info_col1, info_col2, info_col3 = st.columns(3)
            info_col1.metric("Resolusi", f"{cap_info['width']} × {cap_info['height']} px")
            info_col2.metric("Mode / Kanal", f"{cap_info['mode']} ({cap_info['channels']} kanal)")
            info_col3.metric("Kapasitas Maksimal", f"{cap_info['max_bytes']:,} byte")

            secret_text = st.text_area(
                "Pesan Rahasia",
                placeholder="Ketik pesan rahasia yang ingin disembunyikan...",
                height=140,
            )
            password = st.text_input(
                "Password",
                type="password",
                placeholder="Masukkan password yang kuat",
                key="encode_password",
            )

            if st.button("🔒 Enkripsi & Sisipkan ke Gambar", type="primary", use_container_width=True):
                try:
                    payload = encrypt_message(secret_text, password)
                    stego_image = embed_payload(cover_image, payload)

                    mse = calculate_mse(cover_image, stego_image)
                    psnr = calculate_psnr(cover_image, stego_image)
                    used_info = get_image_capacity_info(cover_image, len(payload))
                    stego_png_bytes = _image_to_png_bytes(stego_image)

                    st.success("Pesan berhasil dienkripsi dan disisipkan ke dalam gambar!")

                    m1, m2, m3, m4 = st.columns(4)
                    m1.metric("MSE", f"{mse:.6f}")
                    m2.metric("PSNR", "∞ dB" if math.isinf(psnr) else f"{psnr:.2f} dB")
                    m3.metric("Ukuran Payload", f"{len(payload):,} byte")
                    m4.metric("Kapasitas Terpakai", f"{used_info['utilization_pct']:.3f}%")

                    img_col1, img_col2 = st.columns(2)
                    with img_col1:
                        st.subheader("Gambar Asli")
                        st.image(cover_image, use_container_width=True)
                    with img_col2:
                        st.subheader("Gambar Stego (PNG)")
                        st.image(stego_image, use_container_width=True)

                    st.download_button(
                        label="⬇️ Unduh Gambar Stego (.png)",
                        data=stego_png_bytes,
                        file_name="stego_image.png",
                        mime="image/png",
                        use_container_width=True,
                    )
                except ValueError as exc:
                    st.error(f"Gagal memproses: {exc}")

    with tab_decode:
        uploaded_stego = st.file_uploader(
            "Unggah Gambar Stego (.png)",
            type=["png"],
            key="decode_uploader",
        )
        decode_password = st.text_input(
            "Password Dekripsi",
            type="password",
            placeholder="Masukkan password yang digunakan saat enkripsi",
            key="decode_password",
        )

        if uploaded_stego is not None:
            stego_preview = Image.open(uploaded_stego)
            st.image(stego_preview, caption="Pratinjau Gambar Stego", width=360)

            if st.button("🔓 Ekstrak & Dekripsi Pesan", type="primary", use_container_width=True):
                try:
                    extracted_payload = extract_payload(stego_preview)
                    plaintext = decrypt_message(extracted_payload, decode_password)

                    st.success("Pesan berhasil didekripsi menggunakan **AES-GCM**!")
                    st.text_area("Isi Pesan Rahasia", value=plaintext, height=150, disabled=True)
                except ValueError as exc:
                    st.error(f"Gagal mengekstrak/mendekripsi: {exc}")


if __name__ == "__main__":
    main()
