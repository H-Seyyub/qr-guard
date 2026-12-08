import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

import cv2
import numpy as np

TRUSTED_DOMAIN = "portal.example.com"
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly"}
KEYWORDS = ("login", "verify", "password", "urgent", "secure")


def scan_qr(image_path):
    # Decode bytes rather than using imread, which can fail on Windows Unicode paths.
    try:
        data = np.frombuffer(Path(image_path).read_bytes(), dtype=np.uint8)
        image = cv2.imdecode(data, cv2.IMREAD_COLOR)
        if image is None:
            return None
        text, _, _ = cv2.QRCodeDetector().detectAndDecode(image)
        return text or None
    except (OSError, ValueError, cv2.error):
        return None


def analyze_url(url, trusted_domain=TRUSTED_DOMAIN):
    warnings = []
    try:
        parsed = urlsplit(url.strip())
        domain = (parsed.hostname or "").lower().rstrip(".")
        # Accessing port validates malformed port numbers.
        _ = parsed.port
    except ValueError:
        return "", ["Malformed URL"]

    if parsed.scheme.lower() not in {"http", "https"} or not domain:
        return domain, ["Not a valid HTTP/HTTPS URL; content type not evaluated"]

    if parsed.scheme.lower() != "https":
        warnings.append("HTTPS is not used")
    expected = trusted_domain.strip().lower().rstrip(".")
    if expected and domain != expected:
        warnings.append("Domain does not match expected domain")
    if parsed.username is not None or parsed.password is not None:
        warnings.append("URL contains user information before the hostname")
    try:
        ipaddress.ip_address(domain)
        warnings.append("IP address used instead of domain")
    except ValueError:
        pass
    for word in KEYWORDS:
        if word in url.lower():
            warnings.append(f"Suspicious keyword: {word}")
    if domain in SHORTENERS:
        warnings.append("Known URL shortener detected; final destination unknown")
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
        if any(label.startswith("xn--") for label in ascii_domain.split(".")):
            warnings.append("Internationalized/Punycode hostname; inspect carefully")
    except UnicodeError:
        warnings.append("Hostname encoding is unusual")
    return domain, warnings


def risk_score(warnings):
    return min(len(warnings) * 15, 100)


if __name__ == "__main__":
    base = Path(__file__).resolve().parent
    for name in ("normal_qr.png", "suspicious_qr.png"):
        url = scan_qr(base / name)
        print("\nScanning:", name)
        if not url:
            print("QR code could not be read")
            continue
        domain, warnings = analyze_url(url)
        print("URL:", url, "\nDomain:", domain)
        print("Risk score:", risk_score(warnings), "/ 100")
        for warning in warnings:
            print("[!]", warning)
        if not warnings:
            print("No risk indicators found")
