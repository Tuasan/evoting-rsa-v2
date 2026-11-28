
from getpass import getpass

from argon2 import PasswordHasher
from argon2.exceptions import HashingError

from app import app, db, User

password_hasher = PasswordHasher()


def main():
    with app.app_context():
        db.create_all()

        if User.query.filter_by(role="admin").first():
            print("Da ton tai tai khoan admin. Khong tao them.")
            return

        print("=== KHOI TAO TAI KHOAN ADMIN ===")

        full_name = input("Ho ten admin: ").strip()
        identity_id = input("Ma dinh danh: ").strip()
        email = input("Email (bo trong neu khong dung): ").strip().lower()
        phone = input("So dien thoai (bo trong neu khong dung): ").strip()

        if not full_name or not identity_id:
            print("Ho ten va ma dinh danh khong duoc de trong.")
            return

        if not email and not phone:
            print("Can co email hoac so dien thoai de dang nhap.")
            return

        password = getpass("Mat khau: ")
        confirm = getpass("Nhap lai mat khau: ")

        if len(password) < 12:
            print("Mat khau phai co it nhat 12 ky tu.")
            return

        if password != confirm:
            print("Hai mat khau khong khop.")
            return

        if email and User.query.filter_by(email=email).first():
            print("Email da ton tai.")
            return

        if phone and User.query.filter_by(phone=phone).first():
            print("So dien thoai da ton tai.")
            return

        if User.query.filter_by(identity_id=identity_id).first():
            print("Ma dinh danh da ton tai.")
            return

        try:
            user = User(
                full_name=full_name,
                identity_id=identity_id,
                email=email or None,
                phone=phone or None,
                password_hash=password_hasher.hash(password),
                role="admin",
                is_active=True,
            )

            db.session.add(user)
            db.session.commit()
            print("Tao tai khoan admin thanh cong!")

        except HashingError:
            db.session.rollback()
            print("Khong the bam mat khau. Hay thu lai.")

        except Exception:
            db.session.rollback()
            print("Khong the tao tai khoan. Kiem tra du lieu va thu lai.")


if __name__ == "__main__":
    main()
