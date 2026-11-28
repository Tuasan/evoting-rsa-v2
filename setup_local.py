"""Tao file .env cho test local (chi chay tren may cua anh).

- Neu chua co .env: sinh FLASK_SECRET_KEY moi bang secrets.token_hex(32)
  va ghi .env voi SESSION_COOKIE_SECURE=false (bat buoc khi test local
  qua http://127.0.0.1:5000).
- Neu da co .env va da co khoa: khong ghi de, khong doi khoa cu.
- Khong in khoa ra man hinh. File .env da nam trong .gitignore nen
  khong bi day len GitHub.
- Tren Render KHONG dung file nay: dat bien moi truong trong muc
  Environment cua Render service.

Chay 1 lan:  python setup_local.py
Sau do:     python create_admin.py
            python main.py
"""

import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"


def _has_secret_key(text):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("FLASK_SECRET_KEY="):
            return bool(line.split("=", 1)[1].strip().strip('"').strip("'"))
    return False


def main():
    existing = ENV_PATH.read_text(encoding="utf-8") if ENV_PATH.exists() else ""
    if existing and _has_secret_key(existing):
        print("[+] Da co .env voi FLASK_SECRET_KEY, khong ghi de.")
        print("[+] Chay tiep: python create_admin.py")
        return

    key = secrets.token_hex(32)
    lines = []
    if existing:
        lines = [ln for ln in existing.splitlines() if not ln.strip().startswith("FLASK_SECRET_KEY=")]
    lines.append("FLASK_SECRET_KEY=" + key)
    if not any(ln.strip().startswith("SESSION_COOKIE_SECURE=") for ln in lines):
        lines.append("SESSION_COOKIE_SECURE=false")
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("[+] Da tao .env voi FLASK_SECRET_KEY moi (khong in khoa ra day).")
    print("[+] Chay tiep: python create_admin.py")


if __name__ == "__main__":
    main()
