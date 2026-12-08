import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path
from datetime import datetime

import cv2
from PIL import Image, ImageTk
from scanner import scan_qr, analyze_url, risk_score, TRUSTED_DOMAIN

BASE = Path(__file__).resolve().parent
BG, PANEL = "#0b1120", "#111c2e"
CYAN, GREEN, RED = "#22d3ee", "#4ade80", "#f87171"
WHITE, MUTED, PURPLE = "#f1f5f9", "#94a3b8", "#a78bfa"


class QRGuard:
    def __init__(self, root):
        self.root = root
        self.report = None
        self.camera = None
        self.camera_window = None
        self.camera_job = None
        self.detector = None
        self.camera_photo = None
        root.title("QR Guard - Quishing Detection System")
        root.geometry("950x700")
        root.minsize(760, 560)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)

        tk.Label(root, text="QR GUARD", font=("Consolas", 32, "bold"),
                 bg=BG, fg=CYAN).pack(pady=(12, 0))
        tk.Label(root, text="QUISHING DETECTION SYSTEM v1.1",
                 font=("Consolas", 12), bg=BG, fg=MUTED).pack(pady=(0, 12))
        tk.Label(root, text="Offline heuristic analysis | URLs are never opened",
                 font=("Consolas", 10), bg=BG, fg=MUTED).pack(side="bottom", pady=8)

        container = tk.Frame(root, bg=BG)
        container.pack(fill="both", expand=True, padx=16)
        left = tk.Frame(container, bg=PANEL)
        left.pack(side="left", fill="y", padx=(0, 10))
        right = tk.Frame(container, bg=PANEL)
        right.pack(side="left", fill="both", expand=True)

        preview_frame = tk.Frame(left, bg=PANEL, width=244, height=206)
        preview_frame.pack(padx=12, pady=(12, 6))
        preview_frame.pack_propagate(False)
        self.preview = tk.Label(preview_frame, text="NO QR CODE", bg=PANEL,
                                fg=MUTED, font=("Consolas", 13))
        self.preview.pack(fill="both", expand=True)
        tk.Label(left, text="EXPECTED HOSTNAME", bg=PANEL, fg=MUTED,
                 font=("Consolas", 10)).pack()
        self.expected = tk.StringVar(value=TRUSTED_DOMAIN)
        tk.Entry(left, textvariable=self.expected, bg=BG, fg=WHITE,
                 insertbackground=WHITE, relief="flat", font=("Consolas", 11),
                 width=27).pack(padx=12, pady=(4, 8), ipady=5)

        for text, command, color in (
            ("UPLOAD QR CODE", self.upload, CYAN),
            ("TEST NORMAL QR", lambda: self.analyze_image(BASE / "normal_qr.png"), GREEN),
            ("TEST SUSPICIOUS QR", lambda: self.analyze_image(BASE / "suspicious_qr.png"), RED),
            ("LIVE CAMERA SCAN", self.start_camera, PURPLE),
        ):
            self.button(left, text, command, color)
        self.export_button = self.button(left, "EXPORT SECURITY REPORT", self.export, WHITE)
        self.export_button.configure(state="disabled")

        self.risk_label = tk.Label(right, text="-- / 100", font=("Consolas", 34, "bold"),
                                   bg=PANEL, fg=CYAN)
        self.risk_label.pack(pady=(14, 0))
        tk.Label(right, text="HEURISTIC RISK SCORE", bg=PANEL, fg=MUTED,
                 font=("Consolas", 11)).pack()
        self.status = tk.Label(right, text="AWAITING SCAN", bg=PANEL, fg=CYAN,
                               font=("Consolas", 15, "bold"))
        self.status.pack(pady=12)
        log_frame = tk.Frame(right, bg=BG)
        log_frame.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        self.output = tk.Text(log_frame, bg="#080e19", fg=WHITE,
                              font=("Consolas", 11), wrap="word", relief="flat",
                              padx=12, pady=12, height=12, width=34)
        scrollbar = tk.Scrollbar(log_frame, command=self.output.yview)
        self.output.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.output.pack(side="left", fill="both", expand=True)
        self.output.tag_configure("green", foreground=GREEN)
        self.output.tag_configure("red", foreground=RED)
        self.output.tag_configure("cyan", foreground=CYAN)
        self.write_log([("Waiting for QR code...\n", "cyan")])

    def button(self, parent, text, command, color):
        b = tk.Button(parent, text=text, command=command, bg=color, fg=BG,
                      activebackground=color, font=("Consolas", 10, "bold"),
                      relief="flat", cursor="hand2", width=27, pady=7)
        b.pack(fill="x", padx=12, pady=4)
        return b

    def write_log(self, lines):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        for text, tag in lines:
            self.output.insert("end", text, tag)
        self.output.configure(state="disabled")

    def reset(self):
        self.report = None
        self.export_button.configure(state="disabled")
        self.risk_label.configure(text="-- / 100", fg=CYAN)
        self.status.configure(text="AWAITING SCAN", fg=CYAN)
        self.preview.configure(image="", text="NO QR CODE")
        self.preview.image = None

    def show_preview(self, image):
        image = image.copy().convert("RGB")
        image.thumbnail((240, 200))
        photo = ImageTk.PhotoImage(image)
        self.preview.configure(image=photo, text="")
        self.preview.image = photo

    def fail(self, text):
        self.report = None
        self.export_button.configure(state="disabled")
        self.risk_label.configure(text="-- / 100", fg=CYAN)
        self.status.configure(text="SCAN FAILED", fg=RED)
        self.write_log([(f"[!] {text}\n", "red")])

    def upload(self):
        path = filedialog.askopenfilename(title="Select QR Code", filetypes=[
            ("Image files", "*.png *.jpg *.jpeg *.bmp *.webp"), ("All files", "*.*")])
        if path:
            self.analyze_image(Path(path))

    def analyze_image(self, path):
        self.reset()
        try:
            with Image.open(path) as image:
                self.show_preview(image)
            url = scan_qr(path)
            if url is None:
                self.fail("QR code could not be read. Try a clear, uncropped image.")
                return
            self.analyze_data(url, path.name)
        except Exception as error:
            self.fail(str(error))

    def analyze_data(self, url, source):
        expected = self.expected.get().strip()
        domain, warnings = analyze_url(url, expected)
        score = risk_score(warnings)
        invalid = not domain or any(w.startswith("Not a valid HTTP/HTTPS") or
                                   w == "Malformed URL" for w in warnings)
        if invalid:
            status, color = "NOT EVALUATED AS WEB URL", MUTED
        elif warnings:
            status, color = "SUSPICIOUS QR CODE", RED
        else:
            status, color = "NO RISK INDICATORS", GREEN
        self.risk_label.configure(text="N/A" if invalid else f"{score} / 100", fg=color)
        self.status.configure(text=status, fg=color)
        lines = [("[OK] QR code decoded\n\n", "green"),
                 ("EXTRACTED CONTENT:\n", "cyan"), (url + "\n\n", ""),
                 ("DETECTED HOSTNAME:\n", "cyan"), ((domain or "N/A") + "\n\n", ""),
                 ("EXPECTED HOSTNAME:\n", "cyan"), ((expected or "Not specified") + "\n\n", ""),
                 ("SECURITY ANALYSIS:\n", "cyan")]
        if warnings:
            lines.extend(("[!] " + w + "\n", "red") for w in warnings)
        else:
            lines.append(("[OK] No configured risk indicators found\n", "green"))
        note = "URL was not opened. Score is rule-based, not a probability or safety guarantee."
        lines.append(("\n[INFO] " + note + "\n", "cyan"))
        self.write_log(lines)
        self.report = "\n".join([
            "QR GUARD | SECURITY REPORT", "=" * 50,
            "Date: " + datetime.now().astimezone().isoformat(timespec="seconds"),
            "Source: " + source, "Content: " + repr(url),
            "Detected hostname: " + (domain or "N/A"),
            "Expected hostname: " + (expected or "Not specified"),
            "Status: " + status,
            "Risk score: " + ("N/A" if invalid else f"{score}/100"),
            "", "Indicators:", *(["- " + w for w in warnings] or ["- None found"]),
            "", note, ""])
        self.export_button.configure(state="normal")

    def export(self):
        if not self.report:
            return
        path = filedialog.asksaveasfilename(title="Export Security Report",
                                           defaultextension=".txt",
                                           initialfile="QR_Guard_Report.txt",
                                           filetypes=[("Text report", "*.txt")])
        if path:
            try:
                Path(path).write_text(self.report, encoding="utf-8")
                messagebox.showinfo("QR Guard", "Security report saved.")
            except OSError as error:
                messagebox.showerror("Export failed", str(error))

    def start_camera(self):
        if self.camera_window is not None:
            self.camera_window.lift()
            return
        try:
            self.camera = cv2.VideoCapture(0)
            if not self.camera.isOpened():
                self.stop_camera()
                messagebox.showerror("Camera error", "Could not access the camera. Check camera permissions.")
                return
            self.detector = cv2.QRCodeDetector()
            self.camera_window = tk.Toplevel(self.root)
            self.camera_window.title("QR Guard - Live Camera")
            self.camera_window.configure(bg=BG)
            self.camera_window.protocol("WM_DELETE_WINDOW", self.stop_camera)
            self.camera_window.bind("<Escape>", lambda _: self.stop_camera())
            self.camera_window.bind("<KeyPress-q>", lambda _: self.stop_camera())
            tk.Label(self.camera_window, text="Show a QR code to the camera | Esc to exit",
                     bg=BG, fg=CYAN, font=("Consolas", 12)).pack(pady=10)
            self.camera_view = tk.Label(self.camera_window, bg=BG)
            self.camera_view.pack(padx=10, pady=10)
            self.button(self.camera_window, "CLOSE CAMERA", self.stop_camera, PURPLE)
            self.camera_tick()
        except Exception as error:
            self.stop_camera()
            messagebox.showerror("Camera error", str(error))

    def camera_tick(self):
        self.camera_job = None
        if self.camera is None:
            return
        try:
            ok, frame = self.camera.read()
            if not ok:
                self.stop_camera()
                messagebox.showerror("Camera error", "Could not read a camera frame.")
                return
            try:
                data, _, _ = self.detector.detectAndDecode(frame)
            except cv2.error:
                data = ""
            image = Image.fromarray(cv2.cvtColor(frame, cv2.COLOR_BGR2RGB))
            if data:
                self.stop_camera()
                self.reset()
                self.show_preview(image)
                self.analyze_data(data, "Live camera")
                return
            image.thumbnail((640, 420))
            self.camera_photo = ImageTk.PhotoImage(image)
            self.camera_view.configure(image=self.camera_photo)
            self.camera_job = self.root.after(30, self.camera_tick)
        except Exception as error:
            self.stop_camera()
            messagebox.showerror("Camera error", str(error))

    def stop_camera(self):
        if self.camera_job is not None:
            self.root.after_cancel(self.camera_job)
            self.camera_job = None
        if self.camera is not None:
            self.camera.release()
            self.camera = None
        if self.camera_window is not None:
            self.camera_window.destroy()
            self.camera_window = None
        self.camera_photo = None
        self.detector = None

    def close(self):
        self.stop_camera()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    QRGuard(root)
    root.mainloop()
