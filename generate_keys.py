from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import os

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(
    os.environ.get("APP_DATA_DIR", BASE_DIR / "storage")
)

KEY_DIR = DATA_DIR / "keys"
PRIVATE_KEY_PATH = KEY_DIR / "private_key.pem"
PUBLIC_KEY_PATH = KEY_DIR / "public_key.pem"


def main():
    KEY_DIR.mkdir(parents=True, exist_ok=True)

    if PRIVATE_KEY_PATH.exists() or PUBLIC_KEY_PATH.exists():
        print("Da ton tai tep khoa. Khong ghi de khoa cu.")
        return

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072,
    )

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    PRIVATE_KEY_PATH.write_bytes(private_bytes)
    PUBLIC_KEY_PATH.write_bytes(public_bytes)

    print("Da tao cap khoa RSA.")
    print(f"Khoa cong khai: {PUBLIC_KEY_PATH}")
    print(f"Khoa rieng: {PRIVATE_KEY_PATH}")
    print("KHONG dua khoa rieng len GitHub.")
    print("Luu y: khoa rieng dang luu khong ma hoa. Chi chay lenh nay")
    print("tren may tin cay, roi bao ve file private_key.pem that chat.")


if __name__ == "__main__":
    main()
