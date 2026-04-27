from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import base64
import os


# ─────────────────────────────────────────────
#  FUNGSI 1: PEMBANGKITAN PASANGAN KUNCI RSA
# ─────────────────────────────────────────────
def generate_keys(key_size: int = 2048):
    """
    Membangkitkan pasangan kunci RSA (Public Key dan Private Key).

    Parameter:
        key_size (int): Ukuran kunci dalam bit. Default 2048-bit.
                        Nilai yang direkomendasikan: 2048 atau 4096.

    Return:
        private_key : Objek kunci privat RSA
        public_key  : Objek kunci publik RSA
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,   # Eksponen publik standar (e = 2^16 + 1)
        key_size=key_size
    )
    public_key = private_key.public_key()
    return private_key, public_key


# ─────────────────────────────────────────────
#  FUNGSI 2: SERIALISASI KUNCI KE FORMAT PEM
# ─────────────────────────────────────────────
def serialize_public_key(public_key) -> str:
    """
    Mengkonversi objek public key ke format PEM (string).
    Format PEM (Privacy-Enhanced Mail) adalah standar encoding kunci kriptografi.
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode("utf-8")


def serialize_private_key(private_key) -> str:
    """
    Mengkonversi objek private key ke format PEM (string).
    Kunci privat disimpan tanpa enkripsi (no password) untuk kemudahan pengujian.
    """
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return pem.decode("utf-8")


# ─────────────────────────────────────────────
#  FUNGSI 3: ENKRIPSI PESAN
# ─────────────────────────────────────────────
def enkripsi(pesan: str, public_key) -> str:
    """
    Mengenkripsi pesan plaintext menggunakan Public Key RSA.

    Padding OAEP (Optimal Asymmetric Encryption Padding) digunakan
    sebagai standar keamanan modern yang mencegah serangan padding oracle.
    Hash SHA-256 digunakan pada proses OAEP.

    Parameter:
        pesan      (str) : Pesan asli (plaintext) yang akan dienkripsi
        public_key       : Objek public key RSA

    Return:
        ciphertext (str) : Pesan terenkripsi dalam format Base64
    """
    pesan_bytes = pesan.encode("utf-8")

    ciphertext_bytes = public_key.encrypt(
        pesan_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Encode ke Base64 agar mudah ditampilkan dan disimpan
    ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode("utf-8")
    return ciphertext_b64


# ─────────────────────────────────────────────
#  FUNGSI 4: DEKRIPSI PESAN
# ─────────────────────────────────────────────
def dekripsi(ciphertext_b64: str, private_key) -> str:
    """
    Mendekripsi ciphertext menggunakan Private Key RSA.

    Proses dekripsi adalah kebalikan dari enkripsi. Hanya pemilik
    private key yang dapat membaca pesan yang telah dienkripsi
    dengan public key yang berpasangan.

    Parameter:
        ciphertext_b64 (str) : Ciphertext dalam format Base64
        private_key          : Objek private key RSA

    Return:
        plaintext (str) : Pesan asli hasil dekripsi
    """
    ciphertext_bytes = base64.b64decode(ciphertext_b64.encode("utf-8"))

    plaintext_bytes = private_key.decrypt(
        ciphertext_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return plaintext_bytes.decode("utf-8")


# ─────────────────────────────────────────────
#  FUNGSI 5: TAMPILAN OUTPUT TERFORMAT
# ─────────────────────────────────────────────
def cetak_separator(judul: str = ""):
    lebar = 65
    if judul:
        print(f"\n{'=' * lebar}")
        print(f"  {judul}")
        print(f"{'=' * lebar}")
    else:
        print(f"{'─' * lebar}")


def tampilkan_kunci(label: str, kunci_pem: str):
    """Menampilkan kunci dalam format yang rapi dan terstruktur."""
    print(f"\n  {label}:")
    for baris in kunci_pem.strip().split("\n"):
        print(f"    {baris}")


# ─────────────────────────────────────────────
#  PROGRAM UTAMA
# ─────────────────────────────────────────────
def main():

    cetak_separator("SISTEM PENGAMANAN PESAN DENGAN ALGORITMA RSA")
    print(f"  Standar  : RSA-2048 + OAEP Padding (SHA-256)")
    print(f"  Referensi: NIST SP 800-131A Rev.2")

    # ── LANGKAH 1: Input Pesan ──────────────────────────────
    cetak_separator("LANGKAH 1 : INPUT PESAN")
    original_text = input("\n  Masukkan pesan yang akan dienkripsi:\n  > ")

    if not original_text.strip():
        print("\n  [ERROR] Pesan tidak boleh kosong!")
        return

    # ── LANGKAH 2: Pembangkitan Kunci ──────────────────────
    cetak_separator("LANGKAH 2 : PEMBANGKITAN KUNCI RSA-2048")
    print("\n  Sedang membangkitkan pasangan kunci RSA-2048...")

    private_key, public_key = generate_keys(key_size=2048)

    public_key_pem  = serialize_public_key(public_key)
    private_key_pem = serialize_private_key(private_key)

    print("  [OK] Pasangan kunci berhasil dibangkitkan.")
    tampilkan_kunci("Public Key (untuk Enkripsi)", public_key_pem)
    tampilkan_kunci("Private Key (untuk Dekripsi)", private_key_pem)

    # ── LANGKAH 3: Proses Enkripsi ─────────────────────────
    cetak_separator("LANGKAH 3 : PROSES ENKRIPSI")
    print(f"\n  Original Text : \"{original_text}\"")
    print(f"  Panjang Pesan : {len(original_text)} karakter")
    print("\n  Sedang mengenkripsi pesan dengan Public Key...")

    ciphertext = enkripsi(original_text, public_key)

    print(f"\n  [OK] Enkripsi berhasil!")
    print(f"\n  Ciphertext (Base64):")
    # Tampilkan ciphertext per 60 karakter agar mudah dibaca
    for i in range(0, len(ciphertext), 60):
        print(f"    {ciphertext[i:i+60]}")

    # ── LANGKAH 4: Proses Dekripsi ─────────────────────────
    cetak_separator("LANGKAH 4 : PROSES DEKRIPSI")
    print(f"\n  Sedang mendekripsi ciphertext dengan Private Key...")

    deciphered_text = dekripsi(ciphertext, private_key)

    print(f"\n  [OK] Dekripsi berhasil!")
    print(f"\n  Deciphered Text : \"{deciphered_text}\"")

    # ── LANGKAH 5: Verifikasi ──────────────────────────────
    cetak_separator("LANGKAH 5 : VERIFIKASI HASIL")

    if original_text == deciphered_text:
        print("\n  [SUKSES] Pesan berhasil dienkripsi dan didekripsi!")
        print(f"  Original Text   : \"{original_text}\"")
        print(f"  Deciphered Text : \"{deciphered_text}\"")
        print(f"  Status          : IDENTIK - Integritas pesan terjaga.")
    else:
        print("\n  [GAGAL] Terdapat perbedaan antara pesan asli dan hasil dekripsi!")

    # ── RINGKASAN ──────────────────────────────────────────
    cetak_separator("RINGKASAN PENGUJIAN")
    print(f"\n  Original Text   : \"{original_text}\"")
    print(f"  Ciphertext      : \"{ciphertext[:40]}...\"")
    print(f"  Deciphered Text : \"{deciphered_text}\"")
    print(f"  Ukuran Kunci    : 2048-bit")
    print(f"  Padding         : OAEP (SHA-256)")
    print(f"  Algoritma       : RSA (Rivest–Shamir–Adleman)")
    cetak_separator()
    print()


if __name__ == "__main__":
    main()
