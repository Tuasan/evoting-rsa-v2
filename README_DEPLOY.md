# Huong dan deploy E-Voting RSA - Ban v2

Ban v2 giu nguyen phan ma hoa phieu da dung o ban v1: RSA-3072 OAEP-SHA256
+ AES-256-GCM, moi phieu mot khoa AES ngau nhien, mat khau bam Argon2,
CSRF tren moi form POST, chong bo phieu 2 lan, bang ballots khong luu
user_id. Ban v2 sua cac loi bao mat gap nhat va them chuc nang con thieu.

## Nhung thay doi chinh so voi ban v1

- Xoa han seed demo: khong con tai khoan admin va 3 cu tri mau, khong
  con cuoc bau cu mau, khong in tai khoan ra man hinh.
- Tat debug o ca app.py va main.py. Khi deploy dung gunicorn.
- Them security headers cho moi response: HSTS, CSP, X-Frame-Options DENY,
  X-Content-Type-Options nosniff, Referrer-Policy, Permissions-Policy.
- Session cookie Secure mac dinh bat, session het han sau 2 gio.
- Rate-limit: /login 5 lan/15 phut theo IP + ten dang nhap, /register
  5 lan/gio, /forgot-password 3 lan/gio.
- Dang ky tra cung 1 thong bao chung khi email, so dien thoai hoac ma
  dinh danh bi trung, khong lo truong nao da ton tai.
- Them truong dia chi cho tai khoan, co o nhap o form dang ky va ho so.
- Them quen mat khau: token ngau nhien, chi luu hash SHA256, het han
  sau 30 phut, dung 1 lan, gui qua SMTP.
- Them trang ho so /profile: sua ho ten, email, so dien thoai, dia chi,
  doi mat khau. Ma dinh danh co dinh, khong cho sua. Doi email, so dien
  thoai hoac mat khau can nhap lai mat khau hien tai.
- Admin quan ly tai khoan o /admin/users: khoa, mo lai, xoa mem. Xoa mem
  chi khoa tai khoan va danh dau da xoa, khong xoa phieu bau da bo va
  khong xoa quyen bo phieu da dung. Admin khong tu khoa/xoa chinh minh.
- Ho tro DATABASE_URL cho PostgreSQL, fallback SQLite nhu cu.
- giaodien.py khong ghi de .gitignore va requirements.txt nua. Templates
  la file that trong thu muc templates/.

## Cai dat local

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Tao khoa RSA

```bash
python generate_keys.py
```

Lenh nay tao `storage/keys/public_key.pem` va `storage/keys/private_key.pem`
neu chua co, khong ghi de khoa cu. Khoa rieng dang luu khong ma hoa, chi
chay lenh nay tren may tin cay, dat quyen doc chi cho chu so huu va
KHONG dua len GitHub. Sao luu khoa rieng o noi an toan, mat khoa rieng
la mat toan bo kha nang kiem phieu cac phieu cu.

## Tao tai khoan admin

```bash
python create_admin.py
```

Nhap ho ten, ma dinh danh, email hoac so dien thoai, mat khau tu 12 ky
tu tro len. He thong chi cho 1 admin duy nhat. Dang ky tren web luon
tao role voter, khong tao duoc admin.

## Bien moi truong bat buoc

- `FLASK_SECRET_KEY`: chuoi bi mat dai, ngau nhien. Khong dung chung
  voi khoa RSA, khong dua len Git.
- `DATABASE_URL`: vi du `postgresql://user:pass@host:5432/evoting`.
  Bo trong thi dung SQLite o `storage/evoting.db` nhu cu. Render
  Postgres hoac Neon/Supabase deu dung duoc. Nho cai psycopg2-binary
  da co trong requirements.txt.

## Bien moi truong tuy chon

- `SESSION_COOKIE_SECURE`: mac dinh `true`. Chi dat `false` khi chay
  local qua HTTP.
- `APP_DATA_DIR`: thu muc luu database va khoa, mac dinh `storage/`.
- `SMTP_HOST`, `SMTP_PORT` (mac dinh 587), `SMTP_USER`, `SMTP_PASSWORD`,
  `SMTP_FROM`, `MAIL_USE_TLS` (mac dinh true): cau hinh gui email dat
  lai mat khau. Vi du dung Gmail thi can mat khau ung dung, khong dung
  mat khau dang nhap thuong. Neu chua cau hinh SMTP, link dat lai mat
  khau chi ghi ra log server de test local, khong hien cho nguoi dung.
- `RATELIMIT_STORAGE_URI`: mac dinh `memory://`, du cho 1 worker.
  Neu chay nhieu worker thi doi sang Redis.

## Chay local

```bash
python main.py
```

Mo trinh duyet tai http://127.0.0.1:5000 . Luu y: main.py chay Flask
truc tiep chi de test local, debug da tat.

## Deploy tren Render

1. Day code ban v2 len repo GitHub rieng (private), dam bao .gitignore
   da chan `storage/`, `.env`, `evoting.db`.
2. Tao Web Service, Build Command: `pip install -r requirements.txt`,
   Start Command: `gunicorn app:app`.
3. Dat cac bien moi truong o muc  tren trong phan Environment cua Render,
   bao gom `FLASK_SECRET_KEY`, `DATABASE_URL`, cac bien SMTP.
4. Chay mot lan tren may tin cay hoac tren Render Shell:
   `python generate_keys.py` roi `python create_admin.py`.
   Neu khoa RSA cu van con trong `storage/` thi khong tao lai, giu
   nguyen de kiem phieu cac phieu cu duoc.
5. Neu dung PostgreSQL, chay `python migrate_voting.py` mot lan de
   them cot `address`, `is_deleted` va bang `password_reset_tokens`
   neu database duoc tao tu ban v1.

## VIEC PHAI LAM TAY TREN RENDER - BAN VA CODE KHONG TU LAM

Ban va nay chi sua code, khong tu xoa database live tren Render.
Truoc khi mo lai ban v2 cho nguoi dung that, anh phai lam tay:

1. Xoa 4 tai khoan demo da seed trong database live: admin co email
   admin@evoting.local va 3 cu tri VOTER001, VOTER002, VOTER003.
   Cach lam: vao Render Shell hoac psql, xoa cac dong tuong ung trong
   bang users, va xoa cac dong eligibility cua chung neu co.
2. Doi mat khau admin thanh mat khau manh rieng. Tot nhat la xoa han
   tai khoan admin cu roi tao lai bang `python create_admin.py`.
3. Kiem tra lai rang khong con cuoc bau cu mau nao dang mo trong
   database live.
4. Dat lai `FLASK_SECRET_KEY` moi neu khoa cu tung bi lo hoac tung
   nam trong code.

## Gioi han da biet

- Khoa rieng RSA van luu khong ma hoa tren cung server voi web va
  database. Ai lay duoc file nay la giai ma duoc toan bo phieu bau.
  Muon an toan hon thi tach may kiem phieu rieng hoac dung KMS.
- Dang ky van tu nhap ma dinh danh, khong co xac minh CCCD/MSSV hay
  OTP email/so dien thoai. Ke biet ma dinh danh cua nguoi khac co the
  dang ky truoc. Day la gioi han ve nghiep vu, khong phai loi code.
- Quen mat khau chi gui duoc email. Tai khoan chi co so dien thoai,
  khong co email thi khong nhan duoc link dat lai mat khau.
- Rate-limit dung bo nho trong, neu Render chay nhieu worker thi
  gioi han tinh rieng tung worker. Can Redis neu muon gioi han chung.
- Chua co 2FA cho admin, chua co log kiem toan cho thao tac admin.
