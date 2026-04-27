import streamlit as st
import time
from rsa_enkripsi import *

st.set_page_config(page_title="RSA Encryption App", layout="wide")

st.title("Aplikasi Pengamanan Pesan RSA")
st.caption("RSA-2048 dengan OAEP (SHA-256)")

# ─────────────────────────────
# SESSION STATE
# ─────────────────────────────
if "plaintext_result" not in st.session_state:
    st.session_state.plaintext_result = ""
if "private_key" not in st.session_state:
    st.session_state.private_key = None
if "public_key" not in st.session_state:
    st.session_state.public_key = None
if "ciphertext" not in st.session_state:
    st.session_state.ciphertext = ""
if "encrypt_time" not in st.session_state:
    st.session_state.encrypt_time = 0
if "decrypt_time" not in st.session_state:
    st.session_state.decrypt_time = 0

# ─────────────────────────────
# KEY GENERATION
# ─────────────────────────────
st.subheader("Key Generation")

if st.button("Generate RSA Key"):
    private_key, public_key = generate_keys()
    st.session_state.private_key = private_key
    st.session_state.public_key = public_key
    st.success("Key berhasil dibuat")

col1, col2 = st.columns(2)

with col1:
    st.write("Public Key")
    if st.session_state.public_key:
        st.text_area(
            "",
            serialize_public_key(st.session_state.public_key),
            height=200
        )

with col2:
    st.write("Private Key")
    if st.session_state.private_key:
        st.text_area(
            "",
            serialize_private_key(st.session_state.private_key),
            height=200
        )

# ─────────────────────────────
# INPUT
# ─────────────────────────────
st.subheader("Pesan")

message = st.text_area("Masukkan plaintext")

# ─────────────────────────────
# ENCRYPT & DECRYPT SIDE BY SIDE
# ─────────────────────────────
col3, col4 = st.columns(2)

# ENCRYPT
with col3:
    st.subheader("Enkripsi")

    if st.button("Encrypt"):
        if not message.strip():
            st.error("Pesan kosong")
        elif st.session_state.public_key is None:
            st.error("Generate key dulu")
        else:
            start = time.time()
            ciphertext = encrypt_message(message, st.session_state.public_key)
            end = time.time()

            st.session_state.ciphertext = ciphertext
            st.session_state.encrypt_time = end - start

            st.success("Berhasil")

    st.text_area("Ciphertext", st.session_state.ciphertext, height=150)

    if st.session_state.ciphertext:
        st.caption(f"Waktu: {st.session_state.encrypt_time:.6f} detik")
        st.caption("Menggunakan Public Key berikut:")
        st.code(serialize_public_key(st.session_state.public_key))

# DECRYPT
with col4:
    st.subheader("Dekripsi")

    if st.button("Decrypt"):
        if not st.session_state.ciphertext:
            st.error("Belum ada ciphertext")
        elif st.session_state.private_key is None:
            st.error("Private key belum ada")
        else:
            try:
                start = time.time()
                plaintext = decrypt_message(
                    st.session_state.ciphertext,
                    st.session_state.private_key
                )
                end = time.time()

                st.session_state.plaintext_result = plaintext
                st.session_state.decrypt_time = end - start

                st.success("Berhasil")
            except Exception:
                st.error("Gagal decrypt")

    st.text_area("Hasil Dekripsi", st.session_state.plaintext_result, height=150)

    if st.session_state.plaintext_result:
        st.caption(f"Waktu: {st.session_state.decrypt_time:.6f} detik")
        st.caption("Menggunakan Private Key berikut:")
        st.code(serialize_private_key(st.session_state.private_key))

# ─────────────────────────────
# VERIFIKASI & RINGKASAN
# ─────────────────────────────
st.subheader("Verifikasi")

if st.session_state.plaintext_result:
    if message == st.session_state.plaintext_result:
        st.success("Pesan identik")
    else:
        st.error("Pesan tidak sama")

st.subheader("Ringkasan")

if st.session_state.ciphertext:
    st.write("Original:", message)
    st.write("Cipher:", st.session_state.ciphertext)
    st.write("Decrypt:", st.session_state.plaintext_result)
    st.write(f"Waktu Enkripsi: {st.session_state.encrypt_time:.6f} detik")
    st.write(f"Waktu Dekripsi: {st.session_state.decrypt_time:.6f} detik")
    st.write("Ukuran Kunci: 2048-bit")
    st.write("Padding: OAEP (SHA-256)")
    st.write("Algoritma: RSA")
