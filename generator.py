from pathlib import Path
import qrcode

BASE = Path(__file__).resolve().parent

if __name__ == "__main__":
    qrcode.make("https://portal.example.com").save(BASE / "normal_qr.png")
    qrcode.make("https://portal.example.com.login.example.net").save(BASE / "suspicious_qr.png")
    print("QR codes created successfully!")
