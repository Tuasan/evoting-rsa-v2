from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"

# Ban v2: templates la file nguon that trong thu muc templates/.
# upgrade_templates() chi dam bao thu muc ton tai va KHONG ghi de
# bat ky file nao, dac biet KHONG ghi de .gitignore va requirements.txt
# nhu ban v1 tung lam (ban v1 ghi de .gitignore lam mat dong storage/
# nen khoa rieng RSA co nguy co bi commit len Git).


def upgrade_templates():
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)
    print("[+] Thu muc templates da san sang, khong ghi de file nao.")


if __name__ == "__main__":
    upgrade_templates()
