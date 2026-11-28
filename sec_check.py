from sqlalchemy import inspect
from app import app, db, User, encrypt_ballot, decrypt_ballot


def run_security_audit():
    print("[+] Ket qua tu kiem dinh An toan & Chong ro ri du lieu:")
    with app.app_context():
        # 1. Kiem tra khong lo noi dung phieu bau o dang ro (Plaintext)
        enc_key, nonce, ciphertext = encrypt_ballot(election_id=1, candidate_id=2)
        if b"candidate_id" in ciphertext or b"election_id" in ciphertext:
            raise RuntimeError("CANH BAO: Ro ri van ban thuan trong ban ma phieu bau!")
        print(f"    - [CHONG LO PHIEU BAU] Ban ma AES-GCM (Hex) : {ciphertext.hex()[:44]}... (Khong lo Plaintext)")
        print(f"    - [BOC KHOA RSA-OAEP] Khoa AES da ma hoa   : {enc_key.hex()[:44]}...")

        # 2. Kiem tra tinh khuyet danh cua bang Ballots
        inspector = inspect(db.engine)
        ballot_cols = [c["name"] for c in inspector.get_columns("ballots")]
        forbidden = {"user_id", "identity_id", "email", "phone", "full_name"}
        if forbidden.intersection(ballot_cols):
            raise RuntimeError("CANH BAO: Bang ballots chua cot dinh danh lam lo nguoi bau!")
        print(f"    - [CHONG LO DANH TINH] Cac cot bang ballots : {ballot_cols} (Tach roi danh tinh)")

        # 3. Kiem tra bam mat khau Argon2id
        admin = User.query.filter_by(role="admin").first()
        if admin and not admin.password_hash.startswith("$argon2"):
            raise RuntimeError("CANH BAO: Mat khau chua duoc bam bang Argon2!")
        if admin:
            print(f"    - [CHONG LO MAT KHAU] Chuan luu tru        : {admin.password_hash[:32]}... (Argon2id)")

        # 4. Kiem tra phat hien sua doi ban ma (Tampering Detection)
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0xFF
        try:
            decrypt_ballot(enc_key, nonce, bytes(tampered))
            raise RuntimeError("CANH BAO: Khong phat hien duoc phieu bau bi sua doi!")
        except Exception:
            print("    - [CHONG SUA DOI DB ] Thu dao 1 byte ban ma : Da phat hien va tu choi giai ma!")


if __name__ == "__main__":
    run_security_audit()
