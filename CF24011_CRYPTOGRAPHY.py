import base64
import hashlib
import os
import re
import tkinter as tk
from tkinter import messagebox, scrolledtext

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STUDENT_ID_PATTERN = re.compile(r"^[A-Z]{2}\d{5}$")
COURSE_CODE_PATTERN = re.compile(r"^[A-Z]{3}\d{4}$")


def is_prime(n: int) -> bool:
    if n <= 3:
        return n > 1
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def is_primitive_root(g: int, p: int) -> bool:
    """Check whether g is a primitive root modulo p."""
    n = p - 1
    remaining = n
    factor = 2
    while factor * factor <= remaining:
        if remaining % factor == 0:
            if pow(g, n // factor, p) == 1:
                return False
            while remaining % factor == 0:
                remaining //= factor
        factor += 1
    if remaining > 1:
        if pow(g, n // remaining, p) == 1:
            return False
    return True


def diffie_hellman_exchange(p: int, g: int, priv_a: int, priv_b: int):
    pub_a = pow(g, priv_a, p)
    pub_b = pow(g, priv_b, p)
    secret_a = pow(pub_b, priv_a, p)
    secret_b = pow(pub_a, priv_b, p)
    return pub_a, pub_b, secret_a, secret_b


def sha256_bytes(data: str) -> bytes:
    return hashlib.sha256(data.encode("utf-8")).digest()


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def derive_aes_key(shared_secret: int, p: int, g: int) -> bytes:
    """Educational KDF aligned with the Java BCY3093-DH-AES demonstration."""
    material = f"BCY3093-DH-AES|{p}|{g}|{shared_secret}"
    return sha256_bytes(material)[:16]  # 128-bit AES key


def encrypt_aes_gcm(plaintext: str, key: bytes):
    nonce = os.urandom(12)  # 96-bit nonce
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return (
        base64.b64encode(nonce).decode("utf-8"),
        base64.b64encode(ciphertext).decode("utf-8"),
    )


def decrypt_aes_gcm(nonce_b64: str, ciphertext_b64: str, key: bytes):
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    aesgcm = AESGCM(key)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        return plaintext.decode("utf-8"), True
    except InvalidTag:
        return "", False


def generate_rsa_2048_keypair():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    return private_key, public_key


def sign_rsa_2048(message: str, private_key) -> str:
    signature = private_key.sign(
        message.encode("utf-8"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("utf-8")


def verify_rsa_2048(message: str, signature_b64: str, public_key) -> bool:
    signature = base64.b64decode(signature_b64)
    try:
        public_key.verify(
            signature,
            message.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def public_key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()[:16]


def calculate_grade_and_status(mark: int):
    if mark >= 80:
        grade = "A"
    elif mark >= 75:
        grade = "A-"
    elif mark >= 70:
        grade = "B+"
    elif mark >= 65:
        grade = "B"
    elif mark >= 60:
        grade = "B-"
    elif mark >= 55:
        grade = "C+"
    elif mark >= 50:
        grade = "C"
    else:
        grade = "F"
    status = "PASS" if mark >= 50 else "FAIL"
    return grade, status


def tamper_exam_record(message: str) -> str:
    """Alter Student ID, Course Code, or Mark/Grade/Status realistically."""
    lines = message.splitlines()
    updated = []
    for line in lines:
        if line.startswith("Student ID: "):
            val = line.split(": ", 1)[1].strip()
            last_digit = val[-1] if val else "0"
            new_digit = "9" if last_digit != "9" else "1"
            updated.append(f"Student ID: {val[:-1] + new_digit}")
        elif line.startswith("Course Code: "):
            val = line.split(": ", 1)[1].strip()
            new_val = "BCY2093" if val != "BCY2093" else "BCY3093"
            updated.append(f"Course Code: {new_val}")
        elif line.startswith("Final Examination Mark: "):
            try:
                mark = int(line.split(": ", 1)[1].strip())
                new_mark = 45 if mark >= 50 else 92
                grade, status = calculate_grade_and_status(new_mark)
                updated.append(f"Final Examination Mark: {new_mark}")
                updated.append(f"Grade: {grade}")
                updated.append(f"Result Status: {status}")
            except ValueError:
                updated.append(line)
        elif line.startswith("Grade: ") or line.startswith("Result Status: "):
            continue
        else:
            updated.append(line)
    result = "\n".join(updated)
    if result == message:
        result = message + " "
    return result

class ExamSecurityApp:
    BG = "#F3F6FA"
    WHITE = "#FFFFFF"
    NAVY = "#14213D"
    NAVY_2 = "#1F3154"
    TEAL = "#0F9D91"
    TEAL_DARK = "#087F78"
    TEXT = "#172B4D"
    MUTED = "#718096"
    BORDER = "#DFE6EF"
    LIGHT_TEAL = "#E7F6F4"
    LIGHT_BLUE = "#EDF3FB"
    RED = "#C44552"
    LIGHT_RED = "#FCEDEF"
    AMBER = "#A66A18"
    LIGHT_AMBER = "#FFF5E5"
    LOG_BG = "#101827"
    LOG_PANEL = "#172337"
    LOG_TEXT = "#D8E2F0"

    def __init__(self, root):
        self.root = root
        self.root.title("SecureExam | University Examination Security")
        self.root.geometry("1380x900")
        self.root.minsize(1100, 760)
        self.root.configure(bg=self.BG)

        self.last_plaintext = None
        self.last_signature_b64 = None
        self.last_hash = None
        self.last_aes_key = None
        self.last_nonce_b64 = None
        self.last_ciphertext_b64 = None
        self.last_dh_params = None
        self.log_visible = True

        self.rsa_private_key, self.rsa_public_key = generate_rsa_2048_keypair()
        self.rsa_pub_fp = public_key_fingerprint(self.rsa_public_key)

        self._build_header()
        self._build_body()
        self.write_log(
            f"SecureExam session initialized.\nRSA-2048 public key fingerprint: {self.rsa_pub_fp}\n"
            "Local demonstration only — no network transmission is performed.\n"
            "Use Load Demo to populate sample examination details."
        )

    def _button(self, parent, text, command, bg, fg="white", padx=14):
        return tk.Button(
            parent, text=text, command=command,
            font=("Segoe UI", 9, "bold"), bg=bg, fg=fg,
            activebackground=bg, activeforeground=fg,
            relief="flat", bd=0, padx=padx, pady=9,
            cursor="hand2"
        )

    def _label(self, parent, text, size=9, color=None, bold=False, bg=None):
        return tk.Label(
            parent, text=text, font=("Segoe UI", size, "bold" if bold else "normal"),
            fg=color or self.TEXT, bg=bg or self.WHITE
        )

    def _card(self, parent, title, subtitle=None):
        card = tk.Frame(parent, bg=self.WHITE, highlightbackground=self.BORDER, highlightthickness=1)
        heading = tk.Frame(card, bg=self.WHITE)
        heading.pack(fill="x", padx=18, pady=(15, 3))
        self._label(heading, title, 11, self.TEXT, True).pack(anchor="w")
        if subtitle:
            self._label(card, subtitle, 8, self.MUTED).pack(anchor="w", padx=18, pady=(0, 10))
        return card

    def _entry(self, parent, width=22):
        return tk.Entry(
            parent, width=width, font=("Segoe UI", 10), bg="#F8FAFC",
            fg=self.TEXT, relief="flat", bd=0, insertbackground=self.TEAL,
            highlightthickness=1, highlightbackground=self.BORDER,
            highlightcolor=self.TEAL
        )

    def _build_header(self):
        header = tk.Frame(self.root, bg=self.NAVY, height=86)
        header.pack(fill="x")
        header.pack_propagate(False)

        brand = tk.Frame(header, bg=self.NAVY)
        brand.pack(side="left", padx=26, pady=15)
        tk.Label(brand, text="SECURE", font=("Segoe UI", 17, "bold"),
                 fg="white", bg=self.NAVY).pack(side="left")
        tk.Label(brand, text="EXAM", font=("Segoe UI", 17, "bold"),
                 fg="#55D6C2", bg=self.NAVY).pack(side="left", padx=(4, 0))
        self._label(brand, "UNIVERSITY EXAMINATION SECURITY PORTAL", 8, "#B8C7DD", True, self.NAVY).pack(anchor="w")

        actions = tk.Frame(header, bg=self.NAVY)
        actions.pack(side="right", padx=22, pady=22)
        self._button(actions, "Load Demo", self.load_demo_values, self.TEAL).pack(side="left", padx=4)
        self._button(actions, "Clear Form", self.clear_form, self.NAVY_2).pack(side="left", padx=4)
        self._button(actions, "Reset System", self.reset_system, "#704B70").pack(side="left", padx=4)
        self.toggle_btn = self._button(actions, "Hide Activity Log", self.toggle_log_panel, "#31415F")
        self.toggle_btn.pack(side="left", padx=4)

    def _build_body(self):
        body = tk.Frame(self.root, bg=self.BG)
        body.pack(fill="both", expand=True, padx=20, pady=18)

        # Right panel (fixed width)
        self.log_panel = tk.Frame(body, bg=self.LOG_BG, width=390)
        self.log_panel.pack(side="right", fill="both", padx=(16, 0))
        self.log_panel.pack_propagate(False)
        self._build_log()

        # Left scrollable container
        self.left_wrap = tk.Frame(body, bg=self.BG)
        self.left_wrap.pack(side="left", fill="both", expand=True)

        self.canvas = tk.Canvas(self.left_wrap, bg=self.BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(self.left_wrap, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scrollbar.set)

        scrollbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)

        self.content = tk.Frame(self.canvas, bg=self.BG)
        canvas_window = self.canvas.create_window((0, 0), window=self.content, anchor="nw")

        self.content.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas.bind(
            "<Configure>",
            lambda e: self.canvas.itemconfig(canvas_window, width=e.width),
        )

        def _on_mousewheel(event):
            if event.delta:
                self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
            elif event.num == 4:
                self.canvas.yview_scroll(-3, "units")
            elif event.num == 5:
                self.canvas.yview_scroll(3, "units")

        self.canvas.bind_all("<MouseWheel>", _on_mousewheel)
        self.canvas.bind_all("<Button-4>", _on_mousewheel)
        self.canvas.bind_all("<Button-5>", _on_mousewheel)

        intro = tk.Frame(self.content, bg=self.BG)
        intro.pack(fill="x", pady=(0, 14))
        self._label(intro, "Examination Result Dashboard", 19, self.TEXT, True, self.BG).pack(anchor="w")
        self._label(
            intro,
            "Secure processing, encryption and authenticity verification of student examination records.",
            9, self.MUTED, False, self.BG
        ).pack(anchor="w", pady=(3, 0))

        self._build_input_card()
        self._build_comparison_card()
        self._build_verify_card()

    def _build_input_card(self):
        card = self._card(
            self.content, "01  |  Examination Details & Cryptographic Processing",
            "Enter the key-exchange parameters and student result. The system will generate the protected record and digital signature."
        )
        card.pack(fill="x", pady=(0, 13))

        inner = tk.Frame(card, bg=self.WHITE)
        inner.pack(fill="x", padx=18, pady=(0, 15))

        self._label(inner, "DIFFIE–HELLMAN PARAMETERS", 8, self.TEAL, True).grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 8))
        fields = [
            ("Prime number (p)", "p_entry", 0, 0),
            ("Generator (g)", "g_entry", 0, 2),
            ("Office private key (a)", "a_entry", 1, 0),
            ("Recipient private key (b)", "b_entry", 1, 2),
        ]
        for label, attr, row, col in fields:
            self._label(inner, label, 9, self.MUTED, True).grid(row=row*2+1, column=col, sticky="w", pady=(2, 4))
            ent = self._entry(inner, 19)
            ent.grid(row=row*2+1, column=col+1, sticky="ew", padx=(8, 22), pady=(2, 7), ipady=7)
            setattr(self, attr, ent)

        tk.Frame(inner, bg=self.BORDER, height=1).grid(row=4, column=0, columnspan=4, sticky="ew", pady=8)
        self._label(inner, "STUDENT EXAMINATION RECORD", 8, self.TEAL, True).grid(row=5, column=0, columnspan=4, sticky="w", pady=(0, 8))

        info = [
            ("Student ID", "id_entry", "e.g. CF24011"),
            ("Course code", "course_entry", "e.g. BCY1023"),
            ("Final mark (0–100)", "mark_entry", "e.g. 80"),
        ]
        for i, (label, attr, hint) in enumerate(info):
            col = i
            self._label(inner, label, 9, self.MUTED, True).grid(row=6, column=col, sticky="w", padx=(0, 12))
            ent = self._entry(inner, 22)
            ent.grid(row=7, column=col, sticky="ew", padx=(0, 12), pady=(4, 8), ipady=7)
            ent.insert(0, "")
            ent.configure()
            setattr(self, attr, ent)
        for c in range(4):
            inner.grid_columnconfigure(c, weight=1)

        self._button(
            inner, "RUN SECURE PROCESSING  →",
            self.run_pipeline_and_sign, self.TEAL_DARK, padx=18
        ).grid(row=8, column=0, columnspan=4, sticky="ew", pady=(5, 0))

    def _build_comparison_card(self):
        card = self._card(
            self.content, "02  |  Original vs Received Examination Record",
            "Compare the record before and after the verification stage."
        )
        card.pack(fill="both", expand=True, pady=(0, 13))

        columns = tk.Frame(card, bg=self.WHITE)
        columns.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        left = tk.Frame(columns, bg=self.LIGHT_TEAL, highlightbackground="#C5E7E2", highlightthickness=1)
        right = tk.Frame(columns, bg=self.LIGHT_BLUE, highlightbackground="#D5E1F1", highlightthickness=1)
        left.pack(side="left", fill="both", expand=True, padx=(0, 7))
        right.pack(side="left", fill="both", expand=True, padx=(7, 0))

        self._label(left, "ORIGINAL RECORD  •  SIGNED", 8, self.TEAL_DARK, True, self.LIGHT_TEAL).pack(anchor="w", padx=12, pady=(10, 5))
        self.orig_text = tk.Label(left, text="No examination record generated yet.", font=("Consolas", 9),
                                  bg=self.LIGHT_TEAL, fg=self.TEXT, justify="left", anchor="nw",
                                  wraplength=390, padx=12, pady=8)
        self.orig_text.pack(fill="both", expand=True)

        self._label(right, "RECEIVED RECORD  •  TO BE VERIFIED", 8, "#42658F", True, self.LIGHT_BLUE).pack(anchor="w", padx=12, pady=(10, 5))
        self.recv_text = tk.Label(right, text="Waiting for the received record.", font=("Consolas", 9),
                                  bg=self.LIGHT_BLUE, fg=self.MUTED, justify="left", anchor="nw",
                                  wraplength=390, padx=12, pady=8)
        self.recv_text.pack(fill="both", expand=True)

        self.sig_preview = tk.Label(card, text="RSA signature: Not generated", font=("Consolas", 8),
                                    bg=self.WHITE, fg=self.MUTED, anchor="w", padx=18, pady=5)
        self.sig_preview.pack(fill="x")

    def _build_verify_card(self):
        card = self._card(
            self.content, "03  |  RSA-2048 Digital Signature Verification",
            "Verify the stored signature against the received record. The system does not create a new signature during verification."
        )
        card.pack(fill="x")
        inner = tk.Frame(card, bg=self.WHITE)
        inner.pack(fill="x", padx=18, pady=(0, 14))

        self.tamper_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            inner, text="Simulate tampering (modify Student ID, Course Code and Mark/Grade)",
            variable=self.tamper_var, bg=self.WHITE, fg=self.RED,
            activebackground=self.WHITE, selectcolor=self.LIGHT_RED,
            font=("Segoe UI", 9), cursor="hand2"
        ).pack(anchor="w", pady=(0, 9))

        self._button(inner, "VERIFY STORED RSA SIGNATURE", self.run_signature_verification, self.NAVY_2).pack(fill="x")
        self.verify_status = tk.Label(
            inner, text="WAITING FOR A SIGNED EXAMINATION RECORD",
            font=("Segoe UI", 9, "bold"), bg="#EEF1F5", fg=self.MUTED, pady=11
        )
        self.verify_status.pack(fill="x", pady=(10, 0))

    def _build_log(self):
        top = tk.Frame(self.log_panel, bg=self.LOG_BG)
        top.pack(fill="x", padx=16, pady=(17, 8))
        tk.Label(top, text="SECURITY ACTIVITY", font=("Segoe UI", 11, "bold"),
                 fg="#FFFFFF", bg=self.LOG_BG).pack(anchor="w")
        tk.Label(top, text="Cryptographic operations & audit trail", font=("Segoe UI", 8),
                 fg="#91A2BA", bg=self.LOG_BG).pack(anchor="w", pady=(3, 0))

        status = tk.Frame(self.log_panel, bg=self.LOG_PANEL)
        status.pack(fill="x", padx=14, pady=(4, 10))
        tk.Label(status, text="●  LOCAL SIMULATION ACTIVE", font=("Segoe UI", 8, "bold"),
                 fg="#63D6B8", bg=self.LOG_PANEL, padx=10, pady=9).pack(anchor="w")

        self.log_text = scrolledtext.ScrolledText(
            self.log_panel, font=("Consolas", 8), bg=self.LOG_PANEL,
            fg=self.LOG_TEXT, insertbackground="white", relief="flat",
            padx=12, pady=12, wrap="word"
        )
        self.log_text.pack(fill="both", expand=True, padx=14, pady=(0, 14))

    def toggle_log_panel(self):
        if self.log_visible:
            self.log_panel.pack_forget()
            self.toggle_btn.config(text="Show Activity Log")
            self.log_visible = False
        else:
            self.log_panel.pack(side="right", fill="both", padx=(16, 0), before=self.left_wrap)
            self.log_panel.pack_propagate(False)
            self.toggle_btn.config(text="Hide Activity Log")
            self.log_visible = True

    def write_log(self, msg, clear=False):
        if clear:
            self.log_text.delete("1.0", tk.END)
        self.log_text.insert(tk.END, msg + "\n\n")
        self.log_text.see(tk.END)

    def load_demo_values(self):
        self.clear_form()
        for entry, value in [
            (self.p_entry, "23"), (self.g_entry, "5"),
            (self.a_entry, "6"), (self.b_entry, "15"),
            (self.id_entry, "CF24011"), (self.course_entry, "BCY1023"),
            (self.mark_entry, "80")
        ]:
            entry.insert(0, value)
        self.write_log("Demo values loaded: p=23, g=5, a=6, b=15, CF24011, BCY1023, mark=80.")

    def clear_form(self):
        for entry in (self.p_entry, self.g_entry, self.a_entry, self.b_entry,
                      self.id_entry, self.course_entry, self.mark_entry):
            entry.delete(0, tk.END)
        self.tamper_var.set(False)

    def reset_system(self):
        if not messagebox.askyesno("Reset SecureExam", "Clear all inputs, stored signatures and activity logs?"):
            return
        self.clear_form()
        self.last_plaintext = self.last_signature_b64 = self.last_hash = None
        self.last_aes_key = self.last_nonce_b64 = self.last_ciphertext_b64 = None
        self.last_dh_params = None
        self.orig_text.config(text="No examination record generated yet.")
        self.recv_text.config(text="Waiting for the received record.")
        self.sig_preview.config(text="RSA signature: Not generated")
        self.verify_status.config(text="WAITING FOR A SIGNED EXAMINATION RECORD", bg="#EEF1F5", fg=self.MUTED)
        self.write_log("System reset completed. A new session is ready.", clear=True)

    def _validate_inputs(self):
        try:
            p = int(self.p_entry.get().strip())
            g = int(self.g_entry.get().strip())
            a = int(self.a_entry.get().strip())
            b = int(self.b_entry.get().strip())
            mark = int(self.mark_entry.get().strip())
        except ValueError:
            messagebox.showerror("Invalid Input", "Please enter valid whole numbers for p, g, a, b and Final Mark.")
            return None

        student_id = self.id_entry.get().strip().upper()
        course_code = self.course_entry.get().strip().upper()

        if not STUDENT_ID_PATTERN.fullmatch(student_id):
            messagebox.showerror("Invalid Student ID", "Student ID must follow XX##### format, for example CF24011.")
            return None
        if not COURSE_CODE_PATTERN.fullmatch(course_code):
            messagebox.showerror("Invalid Course Code", "Course code must follow XXX#### format, for example BCY1023.")
            return None
        if p <= 3 or p > 2147483647 or not is_prime(p):
            messagebox.showerror("Invalid Prime", "p must be a prime number between 5 and 2147483647 (demonstration limit).")
            return None
        if g < 2 or g > p - 2 or not is_primitive_root(g, p):
            messagebox.showerror("Invalid Generator", f"{g} is not a valid primitive root for p = {p}.")
            return None
        if not (0 < a < p - 1 and 0 < b < p - 1):
            messagebox.showerror("Invalid Private Key", "Private keys a and b must be between 1 and p - 2.")
            return None
        if not 0 <= mark <= 100:
            messagebox.showerror("Invalid Mark", "Final mark must be between 0 and 100.")
            return None
        return p, g, a, b, student_id, course_code, mark

    def run_pipeline_and_sign(self):
        values = self._validate_inputs()
        if not values:
            return
        p, g, a, b, student_id, course_code, mark = values

        pub_a, pub_b, secret_a, secret_b = diffie_hellman_exchange(p, g, a, b)
        self.last_dh_params = (p, g, a, b, pub_a, pub_b, secret_a, secret_b)

        grade, status = calculate_grade_and_status(mark)
        message = (
            "UNIVERSITY EXAMINATION RESULT\n"
            f"Student ID: {student_id}\n"
            f"Course Code: {course_code}\n"
            f"Final Examination Mark: {mark}\n"
            f"Grade: {grade}\n"
            f"Result Status: {status}"
        )

        aes_key = derive_aes_key(secret_a, p, g)
        nonce_b64, ciphertext_b64 = encrypt_aes_gcm(message, aes_key)
        decrypted_message, recovered = decrypt_aes_gcm(nonce_b64, ciphertext_b64, aes_key)
        if not recovered:
            messagebox.showerror("Encryption Error", "The encrypted record could not be authenticated and recovered.")
            return

        digest = sha256_hex(message)
        signature_b64 = sign_rsa_2048(message, self.rsa_private_key)

        self.last_plaintext = message
        self.last_hash = digest
        self.last_aes_key = aes_key
        self.last_nonce_b64 = nonce_b64
        self.last_ciphertext_b64 = ciphertext_b64
        self.last_signature_b64 = signature_b64

        self.orig_text.config(text=message)
        self.recv_text.config(text=decrypted_message, fg=self.TEXT, bg=self.LIGHT_BLUE)
        self.sig_preview.config(text=f"RSA-2048 signature (Base64): {signature_b64[:105]}...")
        self.verify_status.config(
            text="RECORD PROCESSED & SIGNED — READY FOR VERIFICATION",
            bg=self.LIGHT_AMBER, fg=self.AMBER
        )

        self.write_log("═══ SECURE PROCESSING PIPELINE ═══", clear=True)
        self.write_log("[1] DIFFIE–HELLMAN KEY EXCHANGE")
        self.write_log(f"p={p}, g={g}, private a={a}, private b={b}")
        self.write_log(f"Public A = g^a mod p = {pub_a}")
        self.write_log(f"Public B = g^b mod p = {pub_b}")
        self.write_log(f"Shared secret A = {secret_a}")
        self.write_log(f"Shared secret B = {secret_b}")
        self.write_log(f"Shared secrets match: {secret_a == secret_b}")
        self.write_log("[2] AES-128-GCM ENCRYPTION")
        self.write_log(f"Nonce (Base64): {nonce_b64}")
        self.write_log(f"Ciphertext (Base64): {ciphertext_b64}")
        self.write_log(f"Authenticated decryption: {'SUCCESS' if recovered else 'FAILED'}")
        self.write_log("[3] SHA-256 MESSAGE HASH")
        self.write_log(f"Original digest: {digest}")
        self.write_log("[4] RSA-2048 DIGITAL SIGNATURE")
        self.write_log(f"Public-key fingerprint: {self.rsa_pub_fp}")
        self.write_log(f"Signature stored: {signature_b64[:90]}...")

    def run_signature_verification(self):
        if not self.last_plaintext or not self.last_signature_b64:
            messagebox.showwarning("No Signed Record", "Run secure processing first to create an examination record and signature.")
            return

        original = self.last_plaintext
        tampered = self.tamper_var.get()
        received = tamper_exam_record(original) if tampered else original
        received_digest = sha256_hex(received)
        valid = verify_rsa_2048(received, self.last_signature_b64, self.rsa_public_key)

        self.orig_text.config(text=original, bg=self.LIGHT_TEAL, fg=self.TEXT)
        self.recv_text.config(
            text=received,
            bg=self.LIGHT_RED if tampered else self.LIGHT_BLUE,
            fg=self.RED if tampered else self.TEXT
        )

        self.write_log("═══ RSA-2048 SIGNATURE VERIFICATION ═══")
        self.write_log(f"Original SHA-256: {self.last_hash}")
        self.write_log(f"Received SHA-256: {received_digest}")
        self.write_log(f"Digest match: {self.last_hash == received_digest}")
        self.write_log(f"RSA public-key fingerprint: {self.rsa_pub_fp}")
        self.write_log("Stored signature reused: YES — no re-signing")
        self.write_log(f"Verification result: {'VALID' if valid else 'INVALID'}")

        if valid:
            self.verify_status.config(
                text="✓  VALID — THE RECEIVED RECORD MATCHES THE SIGNED ORIGINAL",
                bg=self.LIGHT_TEAL, fg=self.TEAL_DARK
            )
        else:
            self.verify_status.config(
                text="✕  INVALID — THE RECEIVED RECORD HAS BEEN MODIFIED",
                bg=self.LIGHT_RED, fg=self.RED
            )


if __name__ == "__main__":
    root = tk.Tk()
    app = ExamSecurityApp(root)
    root.mainloop()