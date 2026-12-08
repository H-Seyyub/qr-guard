# QR Guard — Quishing Detection System

An educational Python desktop application for offline QR code security analysis. It decodes uploaded images or live camera frames, checks URLs against a configurable expected hostname and flags suspicious indicators without visiting the URL.

## Features
- Tkinter graphical interface
- QR decoding with OpenCV
- Hostname comparison, HTTP and URL-shortener indicators, IP addresses and Punycode checks
- Heuristic risk score and local text report export
- Two demonstration QR codes using reserved example domains

## Run
```bash
python -m pip install -r requirements.txt
python generator.py
python main.py
```
Tkinter must be installed. Camera access is optional. Run `python scanner.py` for the command-line demonstration.

## Limitations
The score is rule-based, not a probability or guarantee of safety. No network reputation or redirect resolution is performed. The demonstration uses reserved example domains and never opens scanned URLs.
