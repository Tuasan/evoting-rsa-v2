from generate_keys import main as init_keys
from dashboard import upgrade_templates
from fastnews import init_and_migrate_db
from sec_check import run_security_audit
from app import app


def main():
    print("======================================================================")
    print("       HE THONG BO PHIEU DIEN TU E-VOTING (RSA-OAEP & AES-GCM)        ")
    print("======================================================================")
    print("Ban v2 - khong tao tai khoan demo, khong chay debug.")
    print("Khi deploy dung: gunicorn app:app")
    print("Tao admin bang: python create_admin.py")

    # Buoc 1: Dam bao thu muc templates ton tai (khong ghi de file nao).
    upgrade_templates()

    # Buoc 2: Kiem tra va tao cap khoa RSA 3072-bit (tu generate_keys.py).
    init_keys()

    # Buoc 3: Khoi tao CSDL va dong bo bang (tu ThongTinNhanh.py).
    init_and_migrate_db()

    # Buoc 4: Kiem dinh chong ro ri du lieu va bao mat phieu bau.
    run_security_audit()

    print("----------------------------------------------------------------------")
    print(" Khoi tao xong. Chay local bang: python main.py")
    print(" Deploy bang: gunicorn app:app")
    print("======================================================================")

    # Buoc 5: Chay may chu web Flask. Debug LUON TAT o ban v2.
    # Khi deploy tren Render, dung gunicorn thay vi lenh nay.
    app.run(debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
