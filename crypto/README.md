# Crypto Module – FHE CKKS

Dokumentasi integrasi modul kriptografi untuk sistem transaksi toko daring menggunakan **Fully Homomorphic Encryption (FHE)** dengan skema **CKKS** dan library **TenSEAL**.

Dokumen ini ditujukan untuk anggota tim yang mengintegrasikan modul kriptografi dengan backend, frontend, dan database.

---

## 1. Gambaran Umum

Modul ini menyediakan operasi kriptografi agar sistem dapat melakukan perhitungan terhadap data terenkripsi tanpa harus mengetahui nilai aslinya.

Contoh penerapannya:
- Mengenkripsi saldo pengguna.
- Mengenkripsi nilai transaksi.
- Menghitung total harga dan diskon menggunakan ciphertext.
- Memperbarui saldo menggunakan operasi penjumlahan dan pengurangan ciphertext.
- Menyimpan riwayat transaksi dalam bentuk terenkripsi.

Modul kriptografi menggunakan:
- Python 3.11
- TenSEAL 0.3.16
- CKKS (Cheon-Kim-Kim-Song)

**Prinsip utama arsitektur:**

- Client bertanggung jawab atas pembuatan dan penyimpanan Secret Key (SK).
- Server hanya menerima Public Key (PK) dan Relinearization Key (RK).
- Server melakukan komputasi menggunakan ciphertext.
- Hanya client yang dapat mendekripsi hasil komputasi.

Dengan demikian, backend tidak perlu mengetahui saldo maupun nilai transaksi dalam bentuk plaintext.

---

## 2. Struktur Direktori

Struktur modul kriptografi:

```text
crypto/
├── __init__.py
├── config.py
├── client.py
├── evaluator.py
└── serialization.py

accounts/
└── user_001/
    ├── private_context.bin
    ├── public_context.bin
    ├── params.json
    └── account.json
```

Keterangan:

| File | Fungsi |
|---|---|
| `config.py` | Konfigurasi parameter CKKS |
| `client.py` | Pembuatan key, enkripsi, dan dekripsi |
| `evaluator.py` | Operasi aritmetika terhadap ciphertext |
| `serialization.py` | Serialisasi dan konversi Base64 |
| `private_context.bin` | Context yang berisi SK, PK, dan RK |
| `public_context.bin` | Context yang berisi PK dan RK |
| `params.json` | Parameter CKKS |
| `account.json` | Metadata akun dan identitas key |

**Catatan:** TenSEAL menyimpan key dalam bentuk serialized context. Oleh karena itu, PK dan RK berada dalam satu file `public_context.bin`, bukan dua file terpisah seperti `public.key` dan `relin.key`.

---

## 3. Instalasi

Pastikan Python 3.11 sudah tersedia.

Buat virtual environment:

```bash
python -m venv venv
```

Aktifkan virtual environment.

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Dependencies utama:

```text
tenseal==0.3.16
numpy
pytest
```

---

## 4. Pembagian Tanggung Jawab

### Client / Frontend

Client bertanggung jawab untuk:

1. Membuat atau memuat akun kriptografi.
2. Menyimpan private context secara aman.
3. Mengenkripsi data sebelum dikirim ke backend.
4. Mendekripsi hasil komputasi dari backend.
5. Menampilkan hasil dekripsi kepada pengguna.

Client menggunakan class:

```python
from crypto import CryptoClient
```

### Backend

Backend bertanggung jawab untuk:

1. Menerima ciphertext dari client.
2. Menyimpan ciphertext ke database.
3. Melakukan operasi aritmetika menggunakan evaluator.
4. Memperbarui saldo terenkripsi.
5. Menyimpan riwayat transaksi terenkripsi.
6. Mengirim hasil ciphertext kembali kepada client.

Backend menggunakan class:

```python
from crypto import CryptoEvaluator
```

**Backend tidak boleh menerima atau menyimpan `private_context.bin` maupun Secret Key pengguna.**

### Database

Database menyimpan data terenkripsi dalam bentuk string Base64.

Contoh data yang dapat disimpan:

- Encrypted balance.
- Encrypted invoice.
- Encrypted transaction metadata.
- Key ID dan identitas akun.

Database tidak perlu memahami struktur internal ciphertext.

---

## 5. API Modul Kriptografi

### 5.1 CryptoClient

`CryptoClient` digunakan oleh pihak yang memiliki Secret Key.

Import:

```python
from crypto import CryptoClient
```

#### Membuat akun kriptografi

```python
client = CryptoClient.create_account(
    account_dir="accounts/user_001",
    user_id="user_001"
)
```

Fungsi ini:
- Membuat context CKKS.
- Membuat key yang diperlukan.
- Menghasilkan private dan public context.
- Menyimpan parameter dan metadata akun.

Pembuatan akun hanya dilakukan ketika pengguna belum memiliki pasangan key.

#### Memuat akun yang sudah ada

```python
client = CryptoClient.load_account(
    "accounts/user_001",
    expected_user_id="user_001"
)
```

Gunakan fungsi ini untuk memuat key yang sudah dibuat sebelumnya. Jangan membuat pasangan key baru setiap kali pengguna melakukan transaksi.

#### Mengenkripsi data

```python
encrypted_balance = client.encrypt(100000.0)
```

Input dapat berupa scalar maupun list angka:

```python
encrypted_value = client.encrypt(10000.0)

encrypted_vector = client.encrypt([
    10000.0,
    2.0,
    0.1
])
```

Output berupa string Base64.

#### Mendekripsi data

```python
balance = client.decrypt_scalar(encrypted_balance)
```

Untuk ciphertext yang berisi beberapa nilai:

```python
values = client.decrypt(encrypted_vector)
```

Hasil dekripsi hanya boleh dilakukan di sisi client.

#### Mengenkripsi metadata transaksi

```python
encrypted_metadata = client.encrypt_metadata(
    product_id=101,
    quantity=2,
    discount_id=5
)
```

Metadata yang dienkripsi berbentuk:

```text
[product_id, quantity, discount_id]
```

Untuk mendekripsinya:

```python
metadata = client.decrypt_metadata(encrypted_metadata)
```

Hasilnya:

```python
{
    "product_id": 101,
    "quantity": 2,
    "discount_id": 5
}
```

#### Mengekspor public context

```python
public_context = client.export_public_context()
```

Output berupa bytes yang berisi PK dan RK tanpa SK.

Public context inilah yang diberikan kepada backend/evaluator.

---

### 5.2 CryptoEvaluator

`CryptoEvaluator` digunakan oleh backend untuk melakukan komputasi terhadap ciphertext.

Import:

```python
from crypto import CryptoEvaluator
```

Inisialisasi:

```python
public_context = client.export_public_context()

evaluator = CryptoEvaluator(public_context)
```

Dalam implementasi terdistribusi, backend tidak memanggil `client.export_public_context()` secara langsung. Backend menerima public context yang telah diekspor oleh client melalui mekanisme pertukaran key.

#### Mengenkripsi menggunakan public key

Evaluator juga dapat mengenkripsi nilai menggunakan public context:

```python
encrypted_value = evaluator.encrypt(10000.0)
```

Operasi ini tidak membutuhkan Secret Key.

#### Penjumlahan ciphertext

```python
result = evaluator.add(
    encrypted_value_a,
    encrypted_value_b
)
```

Secara matematis:

Enc(a) + Enc(b) = Enc(a+b)

#### Pengurangan ciphertext

```python
result = evaluator.subtract(
    encrypted_balance,
    encrypted_invoice
)
```

Secara matematis:

Enc(a) - Enc(b) = Enc(a-b)

#### Perkalian ciphertext

```python
result = evaluator.multiply(
    encrypted_value_a,
    encrypted_value_b
)
```

Secara matematis:

Enc(a) \times Enc(b) = Enc(a \times b)

#### Menghitung invoice

```python
encrypted_invoice = evaluator.calculate_invoice(
    encrypted_price,
    encrypted_quantity,
    encrypted_discount_factor,
    encrypted_fixed_discount
)
```

Formula perhitungan:

t = (p * q * (1-d)) - k

Keterangan:

| Variabel | Keterangan |
|---|---|
| \(p\) | Harga satuan produk |
| \(q\) | Kuantitas |
| \(d\) | Faktor diskon dalam rentang 0–1 |
| \(k\) | Potongan harga tetap |
| \(t\) | Total invoice |

Semua parameter yang diberikan ke fungsi tersebut harus berupa ciphertext.

#### Memperbarui saldo

Top-up:

```python
updated_balance = evaluator.update_balance_after_topup(
    encrypted_balance,
    encrypted_topup
)
```

Pembelian:

```python
updated_balance = evaluator.update_balance_after_purchase(
    encrypted_balance,
    encrypted_invoice
)
```

Evaluator hanya mengembalikan ciphertext. Untuk mengetahui nilai saldo sebenarnya, client harus mendekripsinya.
