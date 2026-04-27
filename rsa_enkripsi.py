from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
import base64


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
    return private_key, private_key.public_key()


# ─────────────────────────────────────────────
#  FUNGSI 2: SERIALISASI KUNCI KE FORMAT PEM
# ─────────────────────────────────────────────
def serialize_public_key(public_key) -> str:
    """
    Mengkonversi objek public key ke format PEM (string).
    Format PEM (Privacy-Enhanced Mail) adalah standar encoding kunci kriptografi.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def serialize_private_key(private_key) -> str:
    """
    Mengkonversi objek private key ke format PEM (string).
    Kunci privat disimpan tanpa enkripsi (no password) untuk kemudahan pengujian.
    Catatan: Pada implementasi nyata, private key sebaiknya dilindungi dengan password/enkripsi.
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()


# ─────────────────────────────────────────────
#  FUNGSI 3: ENKRIPSI PESAN
# ─────────────────────────────────────────────
def encrypt_message(message: str, public_key) -> str:
    """
    Mengenkripsi pesan plaintext menggunakan Public Key RSA.

    Padding OAEP (Optimal Asymmetric Encryption Padding) digunakan
    sebagai standar keamanan modern yang mengurangi risiko serangan
    seperti padding oracle.
    Hash SHA-256 digunakan pada proses OAEP.
    
    Catatan: RSA memiliki batas ukuran plaintext yang bergantung pada ukuran kunci dan padding.
    Untuk pesan besar, biasanya digunakan hybrid encryption (RSA + AES).

    Parameter:
        message    (str) : Pesan asli (plaintext) yang akan dienkripsi
        public_key       : Objek public key RSA

    Return:
        ciphertext (str) : Pesan terenkripsi dalam format Base64
    """
    ciphertext = public_key.encrypt(
        message.encode(),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(ciphertext).decode()


# ─────────────────────────────────────────────
#  FUNGSI 4: DEKRIPSI PESAN
# ─────────────────────────────────────────────
def decrypt_message(ciphertext_b64: str, private_key) -> str:
    """
    Mendekripsi ciphertext menggunakan Private Key RSA.

    Proses dekripsi adalah kebalikan dari enkripsi. Hanya pemilik
    private key yang dapat membaca pesan yang telah dienkripsi
    dengan public key yang berpasangan.
    
    Catatan: Fungsi ini akan menghasilkan error jika ciphertext tidak valid atau key tidak sesuai

    Parameter:
        ciphertext_b64 (str) : Ciphertext dalam format Base64
        private_key          : Objek private key RSA

    Return:
        plaintext (str) : Pesan asli hasil dekripsi
    """
    ciphertext = base64.b64decode(ciphertext_b64.encode())
    
    plaintext = private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext.decode()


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
