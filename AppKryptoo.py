#!/usr/bin/env python3
"""
CryptoSuite Pro - Fixed & cleaned version
- Full GUI (tkinter + ttk)
- Algorithms: Caesar, Vigenère, AES (Fernet), RSA (2048)
- Super encryption (Caesar -> Vigenere -> AES -> RSA)
- Key save/load, export results, clear fields
- Corrected Tk usage (no unknown option "-frame")
Requirements:
    pip install cryptography pyperclip
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import pyperclip
import base64
import json
import os
import threading
import time
from datetime import datetime

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes

# ---------------- Professional Cryptography Algorithms ---------------- #

class CryptoEngine:
    def __init__(self):
        self.aes_key = None
        self.rsa_private_key = None
        self.rsa_public_key = None
        self.generate_keys()
    
    def generate_keys(self):
        """Generate new AES and RSA keys"""
        self.aes_key = Fernet.generate_key()
        self.rsa_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.rsa_public_key = self.rsa_private_key.public_key()
    
    def save_keys(self, filename):
        """Save keys to file"""
        keys = {
            'aes_key': base64.b64encode(self.aes_key).decode(),
            'rsa_private': self.rsa_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ).decode()
        }
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(keys, f)
    
    def load_keys(self, filename):
        """Load keys from file"""
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                keys = json.load(f)
            self.aes_key = base64.b64decode(keys['aes_key'].encode())
            self.rsa_private_key = serialization.load_pem_private_key(
                keys['rsa_private'].encode(),
                password=None
            )
            self.rsa_public_key = self.rsa_private_key.public_key()
            return True
        except Exception:
            return False

    # Caesar Cipher
    def caesar_encrypt(self, text, shift):
        if not text:
            raise ValueError("Text cannot be empty")
        result = ""
        for char in text:
            if char.isalpha():
                shift_base = 65 if char.isupper() else 97
                result += chr((ord(char) - shift_base + shift) % 26 + shift_base)
            else:
                result += char
        return result

    def caesar_decrypt(self, text, shift):
        return self.caesar_encrypt(text, -shift)

    # Vigenere Cipher
    def vigenere_encrypt(self, text, key):
        if not text or not key:
            raise ValueError("Text and key cannot be empty")
        result = ""
        key = key.lower()
        key_idx = 0
        for char in text:
            if char.isalpha():
                shift = ord(key[key_idx % len(key)]) - 97
                base = 65 if char.isupper() else 97
                result += chr((ord(char) - base + shift) % 26 + base)
                key_idx += 1
            else:
                result += char
        return result

    def vigenere_decrypt(self, text, key):
        if not text or not key:
            raise ValueError("Text and key cannot be empty")
        result = ""
        key = key.lower()
        key_idx = 0
        for char in text:
            if char.isalpha():
                shift = ord(key[key_idx % len(key)]) - 97
                base = 65 if char.isupper() else 97
                result += chr((ord(char) - base - shift) % 26 + base)
                key_idx += 1
            else:
                result += char
        return result

    # AES Encryption
    def aes_encrypt(self, text):
        if not text:
            raise ValueError("Text cannot be empty")
        fernet = Fernet(self.aes_key)
        return fernet.encrypt(text.encode()).decode()

    def aes_decrypt(self, ciphertext):
        if not ciphertext:
            raise ValueError("Ciphertext cannot be empty")
        fernet = Fernet(self.aes_key)
        return fernet.decrypt(ciphertext.encode()).decode()

    # RSA Encryption
    def rsa_encrypt(self, text):
        if not text:
            raise ValueError("Text cannot be empty")
        # RSA + OAEP with 2048-bit => safe payload limit ~190 bytes
        if len(text.encode('utf-8')) > 190:
            raise ValueError("Text too long for RSA encryption (max ~190 bytes)")
        
        ciphertext = self.rsa_public_key.encrypt(
            text.encode('utf-8'),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(),
                         label=None)
        )
        return base64.b64encode(ciphertext).decode()

    def rsa_decrypt(self, ciphertext):
        if not ciphertext:
            raise ValueError("Ciphertext cannot be empty")
        ciphertext_bytes = base64.b64decode(ciphertext.encode())
        plaintext = self.rsa_private_key.decrypt(
            ciphertext_bytes,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                         algorithm=hashes.SHA256(),
                         label=None)
        )
        return plaintext.decode('utf-8')

    # Super Encryption
    def super_encrypt(self, text, shift, vig_key):
        step1 = self.caesar_encrypt(text, shift)
        step2 = self.vigenere_encrypt(step1, vig_key)
        step3 = self.aes_encrypt(step2)
        step4 = self.rsa_encrypt(step3)
        return step4

    def super_decrypt(self, ciphertext, shift, vig_key):
        step1 = self.rsa_decrypt(ciphertext)
        step2 = self.aes_decrypt(step1)
        step3 = self.vigenere_decrypt(step2, vig_key)
        step4 = self.caesar_decrypt(step3, shift)
        return step4


# ---------------- Professional GUI Application ---------------- #

class ProfessionalCryptoApp:
    def __init__(self, root):
        self.root = root
        self.crypto_engine = CryptoEngine()
        self.results = {}  # store recent results for export
        self.setup_main_window()
        self.setup_styles()
        self.create_menu()
        self.create_main_interface()
        
    def setup_main_window(self):
        self.root.title("🔐 Tugas Kriptografi - Advanced Encryption & Decryption Tool")
        self.root.geometry("900x700")
        self.root.configure(bg="#f0f0f0")
        self.root.resizable(True, True)
        self.center_window()
        
    def center_window(self):
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() // 2) - (900 // 2)
        y = (self.root.winfo_screenheight() // 2) - (700 // 2)
        self.root.geometry(f"900x700+{x}+{y}")
        
    def setup_styles(self):
        style = ttk.Style()
        # choose a sensible theme available
        for t in ('clam','alt','default'):
            if t in style.theme_names():
                style.theme_use(t)
                break
        # basic style settings
        try:
            style.configure("TNotebook", background="#f0f0f0", borderwidth=0)
            style.configure("TNotebook.Tab", padding=[12, 8], font=("Segoe UI", 10, "bold"))
            style.configure("TFrame", background="#f0f0f0")
            style.configure("TLabel", background="#f0f0f0", foreground="#000000", font=("Segoe UI", 10))
            style.configure("TEntry", font=("Courier", 10))
            style.configure("TButton", font=("Segoe UI", 9, "bold"), padding=[8, 4])
            style.configure("TLabelframe", background="#f0f0f0", foreground="#000000")
            style.configure("TLabelframe.Label", background="#f0f0f0", foreground="#000000", font=("Segoe UI", 10, "bold"))
        except Exception:
            pass
                 
    def create_menu(self):
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)
        
        # File Menu
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="🔑 Generate New Keys", command=self.generate_keys)
        file_menu.add_command(label="💾 Save Keys", command=self.save_keys)
        file_menu.add_command(label="📁 Load Keys", command=self.load_keys)
        file_menu.add_separator()
        file_menu.add_command(label="📤 Export Results", command=self.export_results)
        file_menu.add_separator()
        file_menu.add_command(label="❌ Exit", command=self.root.quit)
        menubar.add_cascade(label="File", menu=file_menu)
        
        # Tools Menu
        tools_menu = tk.Menu(menubar, tearoff=0)
        tools_menu.add_command(label="🧹 Clear All Fields", command=self.clear_all)
        tools_menu.add_command(label="🔄 Reset Keys", command=self.reset_keys)
        menubar.add_cascade(label="Tools", menu=tools_menu)
        
        # Help Menu
        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="❓ About Algorithms", command=self.show_algorithm_info)
        help_menu.add_command(label="📖 User Guide", command=self.show_user_guide)
        help_menu.add_command(label="ℹ️ About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

    def create_main_interface(self):
        # Status bar
        self.status_bar = ttk.Label(self.root, text="Ready • Keys generated", relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)
        
        # Main container
        main_frame = ttk.Frame(self.root)
        main_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Notebook with tabs
        self.notebook = ttk.Notebook(main_frame)
        self.notebook.pack(fill="both", expand=True)
        
        # Add algorithm tabs
        self.add_caesar_tab()
        self.add_vigenere_tab()
        self.add_aes_tab()
        self.add_rsa_tab()
        self.add_super_tab()
        
    def create_crypto_tab(self, title, icon="🔐"):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text=f"{icon} {title}")
        main_container = ttk.Frame(frame, padding=8)
        main_container.pack(fill="both", expand=True)
        return main_container
        
    def create_input_section(self, parent, title="Input Text"):
        section_frame = ttk.LabelFrame(parent, text=title, padding=8)
        section_frame.pack(fill="x", pady=(0, 8))
        text_widget = tk.Text(section_frame, height=6, font=("Courier", 10), bg="#ffffff", fg="#000000", insertbackground="#000000")
        text_widget.pack(fill="x")
        return text_widget
        
    def create_output_section(self, parent, title="Output"):
        section_frame = ttk.LabelFrame(parent, text=title, padding=8)
        section_frame.pack(fill="x", pady=(0, 8))
        text_widget = tk.Text(section_frame, height=6, font=("Courier", 10), bg="#fafafa", fg="#000000", insertbackground="#000000")
        text_widget.pack(fill="x")
        return text_widget
        
    def create_button_frame(self, parent, encrypt_cmd, decrypt_cmd, copy_cmd):
        btn_frame = ttk.Frame(parent)
        btn_frame.pack(pady=8)
        encrypt_btn = ttk.Button(btn_frame, text="🔒 Encrypt", command=encrypt_cmd)
        decrypt_btn = ttk.Button(btn_frame, text="🔓 Decrypt", command=decrypt_cmd)
        copy_btn = ttk.Button(btn_frame, text="📋 Copy Result", command=copy_cmd)
        clear_btn = ttk.Button(btn_frame, text="🧹 Clear", command=lambda: self.clear_tab_fields(parent))
        encrypt_btn.grid(row=0, column=0, padx=6)
        decrypt_btn.grid(row=0, column=1, padx=6)
        copy_btn.grid(row=0, column=2, padx=6)
        clear_btn.grid(row=0, column=3, padx=6)
        
    def add_caesar_tab(self):
        frame = self.create_crypto_tab("Caesar Cipher", "🔄")
        info_frame = ttk.LabelFrame(frame, text="ℹ️ Algorithm Info", padding=8)
        info_frame.pack(fill="x", pady=(0, 8))
        info_label = ttk.Label(info_frame, text="Caesar Cipher shifts each letter by a fixed number of positions in the alphabet.\nSimple but historically significant encryption method.", justify="left")
        info_label.pack(anchor="w")
        
        input_text = self.create_input_section(frame, "📝 Enter your text")
        param_frame = ttk.LabelFrame(frame, text="⚙️ Parameters", padding=8)
        param_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(param_frame, text="Shift Value (0-25):").grid(row=0, column=0, sticky="w", pady=5)
        shift_entry = ttk.Entry(param_frame, font=("Courier", 10))
        shift_entry.grid(row=0, column=1, sticky="ew", padx=(8,0))
        shift_entry.insert(0, "3")
        param_frame.grid_columnconfigure(1, weight=1)
        output_text = self.create_output_section(frame, "✨ Result")
        
        def encrypt_action():
            self.perform_operation(lambda: self.crypto_engine.caesar_encrypt(input_text.get("1.0","end-1c"), int(shift_entry.get())), output_text, "Caesar encryption")
        def decrypt_action():
            self.perform_operation(lambda: self.crypto_engine.caesar_decrypt(input_text.get("1.0","end-1c"), int(shift_entry.get())), output_text, "Caesar decryption")
        def copy_action():
            self.copy_to_clipboard(output_text)
        self.create_button_frame(frame, encrypt_action, decrypt_action, copy_action)
        
    def add_vigenere_tab(self):
        frame = self.create_crypto_tab("Vigenère Cipher", "🔤")
        info_frame = ttk.LabelFrame(frame, text="ℹ️ Algorithm Info", padding=8)
        info_frame.pack(fill="x", pady=(0, 8))
        info_label = ttk.Label(info_frame, text="Vigenère Cipher uses a repeating keyword to shift letters by different amounts.\nMuch stronger than Caesar cipher due to polyalphabetic substitution.", justify="left")
        info_label.pack(anchor="w")
        
        input_text = self.create_input_section(frame, "📝 Enter your text")
        param_frame = ttk.LabelFrame(frame, text="⚙️ Parameters", padding=8)
        param_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(param_frame, text="Keyword (letters only):").grid(row=0, column=0, sticky="w", pady=5)
        key_entry = ttk.Entry(param_frame, font=("Courier", 10))
        key_entry.grid(row=0, column=1, sticky="ew", padx=(8,0))
        key_entry.insert(0, "SECRET")
        param_frame.grid_columnconfigure(1, weight=1)
        output_text = self.create_output_section(frame, "✨ Result")
        
        def encrypt_action():
            self.perform_operation(lambda: self.crypto_engine.vigenere_encrypt(input_text.get("1.0","end-1c"), key_entry.get()), output_text, "Vigenère encryption")
        def decrypt_action():
            self.perform_operation(lambda: self.crypto_engine.vigenere_decrypt(input_text.get("1.0","end-1c"), key_entry.get()), output_text, "Vigenère decryption")
        def copy_action():
            self.copy_to_clipboard(output_text)
        self.create_button_frame(frame, encrypt_action, decrypt_action, copy_action)
        
    def add_aes_tab(self):
        frame = self.create_crypto_tab("AES Encryption", "🛡️")
        info_frame = ttk.LabelFrame(frame, text="ℹ️ Algorithm Info", padding=8)
        info_frame.pack(fill="x", pady=(0, 8))
        info_label = ttk.Label(info_frame, text="Advanced Encryption Standard (AES) - Industry standard symmetric encryption.\nExtremely secure and fast.", justify="left")
        info_label.pack(anchor="w")
        
        input_text = self.create_input_section(frame, "📝 Enter your text")
        output_text = self.create_output_section(frame, "✨ Result")
        
        def encrypt_action():
            self.perform_operation(lambda: self.crypto_engine.aes_encrypt(input_text.get("1.0","end-1c")), output_text, "AES encryption")
        def decrypt_action():
            self.perform_operation(lambda: self.crypto_engine.aes_decrypt(input_text.get("1.0","end-1c")), output_text, "AES decryption")
        def copy_action():
            self.copy_to_clipboard(output_text)
        self.create_button_frame(frame, encrypt_action, decrypt_action, copy_action)
        
    def add_rsa_tab(self):
        frame = self.create_crypto_tab("RSA Encryption", "🔐")
        info_frame = ttk.LabelFrame(frame, text="ℹ️ Algorithm Info", padding=8)
        info_frame.pack(fill="x", pady=(0, 8))
        info_label = ttk.Label(info_frame, text="RSA - Asymmetric encryption using public/private key pairs.\nSecure for small messages (max ~190 bytes).", justify="left")
        info_label.pack(anchor="w")
        
        warning_frame = ttk.LabelFrame(frame, text="⚠️ Important Notes", padding=8)
        warning_frame.pack(fill="x", pady=(0, 8))
        warning_label = ttk.Label(warning_frame, text="• Maximum text length: ~190 bytes\n• Uses 2048-bit key for demonstration\n• Same key pair used for this session", justify="left")
        warning_label.pack(anchor="w")
        
        input_text = self.create_input_section(frame, "📝 Enter your text (max ~190 bytes)")
        output_text = self.create_output_section(frame, "✨ Result")
        
        def encrypt_action():
            self.perform_operation(lambda: self.crypto_engine.rsa_encrypt(input_text.get("1.0","end-1c")), output_text, "RSA encryption")
        def decrypt_action():
            self.perform_operation(lambda: self.crypto_engine.rsa_decrypt(input_text.get("1.0","end-1c")), output_text, "RSA decryption")
        def copy_action():
            self.copy_to_clipboard(output_text)
        self.create_button_frame(frame, encrypt_action, decrypt_action, copy_action)
        
    def add_super_tab(self):
        frame = self.create_crypto_tab("Super Encryption", "🚀")
        info_frame = ttk.LabelFrame(frame, text="ℹ️ Algorithm Info", padding=8)
        info_frame.pack(fill="x", pady=(0, 8))
        info_label = ttk.Label(info_frame, text="Combines: Caesar → Vigenère → AES → RSA. Suitable for demonstration; slower but layered.", justify="left")
        info_label.pack(anchor="w")
        
        input_text = self.create_input_section(frame, "📝 Enter your text")
        param_frame = ttk.LabelFrame(frame, text="⚙️ Parameters", padding=8)
        param_frame.pack(fill="x", pady=(0, 8))
        ttk.Label(param_frame, text="Caesar Shift (0-25):").grid(row=0, column=0, sticky="w", pady=5)
        shift_entry = ttk.Entry(param_frame, font=("Courier", 10))
        shift_entry.grid(row=0, column=1, sticky="ew", padx=(8,0))
        shift_entry.insert(0, "7")
        ttk.Label(param_frame, text="Vigenère Key:").grid(row=1, column=0, sticky="w", pady=5)
        key_entry = ttk.Entry(param_frame, font=("Courier", 10))
        key_entry.grid(row=1, column=1, sticky="ew", padx=(8,0))
        key_entry.insert(0, "SUPERSECRET")
        param_frame.grid_columnconfigure(1, weight=1)
        
        output_text = self.create_output_section(frame, "✨ Result")
        
        def encrypt_action():
            self.perform_operation(lambda: self.crypto_engine.super_encrypt(input_text.get("1.0","end-1c"), int(shift_entry.get()), key_entry.get()), output_text, "Super encryption", show_progress=True)
        def decrypt_action():
            self.perform_operation(lambda: self.crypto_engine.super_decrypt(input_text.get("1.0","end-1c"), int(shift_entry.get()), key_entry.get()), output_text, "Super decryption", show_progress=True)
        def copy_action():
            self.copy_to_clipboard(output_text)
        self.create_button_frame(frame, encrypt_action, decrypt_action, copy_action)
    
    def perform_operation(self, operation, output_widget, operation_name, show_progress=False):
        """Perform cryptographic operation with error handling and progress indication"""
        if show_progress:
            self.show_progress(operation_name)
        
        def run_operation():
            try:
                result = operation()
                # store result for export
                self.results[operation_name] = result
                self.root.after(0, lambda: self.operation_success(result, output_widget, operation_name))
            except Exception as e:
                self.root.after(0, lambda: self.operation_error(str(e), operation_name))
        
        threading.Thread(target=run_operation, daemon=True).start()
    
    def operation_success(self, result, output_widget, operation_name):
        output_widget.delete("1.0", tk.END)
        output_widget.insert(tk.END, result)
        self.update_status(f"✅ {operation_name} completed successfully")
        
    def operation_error(self, error_msg, operation_name):
        messagebox.showerror("Operation Error", f"{operation_name} failed:\n{error_msg}")
        self.update_status(f"❌ {operation_name} failed")
    
    def show_progress(self, operation_name):
        self.update_status(f"⏳ Performing {operation_name}...")
        
    def copy_to_clipboard(self, text_widget):
        try:
            content = text_widget.get("1.0", "end-1c")
            if content.strip():
                pyperclip.copy(content)
                self.update_status("📋 Copied to clipboard")
                self.show_tooltip("Copied!")
            else:
                messagebox.showwarning("Nothing to Copy", "No content to copy to clipboard.")
        except Exception as e:
            messagebox.showerror("Copy Error", f"Failed to copy: {str(e)}")
    
    def show_tooltip(self, message):
        tooltip = tk.Toplevel(self.root)
        tooltip.wm_overrideredirect(True)
        tooltip.configure(bg="#4a9eff")
        label = tk.Label(tooltip, text=message, bg="#4a9eff", fg="white", font=("Segoe UI", 9))
        label.pack()
        x = self.root.winfo_rootx() + self.root.winfo_width()//2
        y = self.root.winfo_rooty() + 50
        tooltip.geometry(f"+{x}+{y}")
        self.root.after(1200, tooltip.destroy)
        
    def update_status(self, message):
        self.status_bar.config(text=f"{message} • {datetime.now().strftime('%H:%M:%S')}")
        
    def clear_tab_fields(self, parent):
        """Recursively clear Text and Entry widgets in given parent widget"""
        def recurse(w):
            for child in w.winfo_children():
                # If it's a text widget
                if isinstance(child, tk.Text):
                    child.delete("1.0", tk.END)
                # Entry types: ttk.Entry or tk.Entry
                elif isinstance(child, ttk.Entry) or isinstance(child, tk.Entry):
                    try:
                        child.delete(0, tk.END)
                    except Exception:
                        pass
                else:
                    recurse(child)
        recurse(parent)
                
    def clear_all(self):
        result = messagebox.askyesno("Clear All", "Clear all text fields in all tabs?")
        if result:
            for tab_id in self.notebook.tabs():
                tab_frame = self.notebook.nametowidget(tab_id)
                self.clear_tab_fields(tab_frame)
            self.update_status("🧹 All fields cleared")
    
    def generate_keys(self):
        result = messagebox.askyesno("Generate New Keys", "Generate new AES and RSA keys?\nThis will invalidate previously encrypted data.")
        if result:
            self.crypto_engine.generate_keys()
            self.update_status("🔑 New keys generated")
            
    def save_keys(self):
        filename = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON files", "*.json"), ("All files", "*.*")], title="Save Encryption Keys")
        if filename:
            try:
                self.crypto_engine.save_keys(filename)
                self.update_status(f"💾 Keys saved to {os.path.basename(filename)}")
            except Exception as e:
                messagebox.showerror("Save Error", f"Failed to save keys: {str(e)}")
                
    def load_keys(self):
        filename = filedialog.askopenfilename(filetypes=[("JSON files", "*.json"), ("All files", "*.*")], title="Load Encryption Keys")
        if filename:
            if self.crypto_engine.load_keys(filename):
                self.update_status(f"📁 Keys loaded from {os.path.basename(filename)}")
            else:
                messagebox.showerror("Load Error", "Failed to load keys from file.")
                
    def export_results(self):
        """Export stored results to a text file"""
        if not self.results:
            messagebox.showinfo("No Results", "No results to export yet.")
            return
        filename = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text files", "*.txt"), ("All files", "*.*")], title="Export Results")
        if filename:
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write("=" * 60 + "\n")
                    f.write("CryptoSuite Pro - Encryption Results Export\n")
                    f.write(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write("=" * 60 + "\n\n")
                    for k, v in self.results.items():
                        f.write(f"[{k}]\n")
                        f.write(v + "\n\n")
                self.update_status(f"📤 Results exported to {os.path.basename(filename)}")
                messagebox.showinfo("Export Complete", f"Results exported successfully to:\n{filename}")
            except Exception as e:
                messagebox.showerror("Export Error", f"Failed to export results: {str(e)}")
    
    def reset_keys(self):
        result = messagebox.askyesno("Reset Keys", "Reset all encryption keys to default?\nThis will generate new random keys.")
        if result:
            self.crypto_engine.generate_keys()
            self.update_status("🔄 Keys reset successfully")
            messagebox.showinfo("Reset Complete", "All encryption keys have been reset.")
    
    def show_algorithm_info(self):
        info_window = tk.Toplevel(self.root)
        info_window.title("📚 Cryptographic Algorithms Guide")
        info_window.geometry("600x500")
        info_window.resizable(True, True)
        text_frame = ttk.Frame(info_window)
        text_frame.pack(fill="both", expand=True, padx=10, pady=10)
        info_text = tk.Text(text_frame, bg="#ffffff", fg="#000000", font=("Courier", 10), wrap=tk.WORD)
        scrollbar = ttk.Scrollbar(text_frame, orient="vertical", command=info_text.yview)
        info_text.configure(yscrollcommand=scrollbar.set)
        algorithm_info = (
            "🔐 CRYPTOGRAPHIC ALGORITHMS GUIDE\n\n"
            "1. CAESAR CIPHER\n   • Type: Substitution cipher\n   • Very weak - educational\n\n"
            "2. VIGENÈRE CIPHER\n   • Type: Polyalphabetic substitution\n   • Stronger than Caesar but breakable\n\n"
            "3. AES (Fernet)\n   • Symmetric, authenticated encryption\n\n"
            "4. RSA\n   • Asymmetric encryption for small messages\n\n"
            "5. SUPER ENCRYPTION\n   • Layered demo: Caesar -> Vigenere -> AES -> RSA\n\n"
            "Security recommendations: Use AES for data, RSA for key exchange, keep keys safe."
        )
        info_text.insert("1.0", algorithm_info)
        info_text.config(state="disabled")
        info_text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
    
    def show_user_guide(self):
        guide_window = tk.Toplevel(self.root)
        guide_window.title("📖 User Guide")
        guide_window.geometry("550x450")
        text_frame = ttk.Frame(guide_window)
        text_frame.pack(fill="both", expand=True, padx=10, pady=10)
        guide_text = tk.Text(text_frame, bg="#ffffff", fg="#000000", font=("Segoe UI", 10), wrap=tk.WORD)
        scrollbar = ttk.Scrollbar(text_frame, orient="vertical", command=guide_text.yview)
        guide_text.configure(yscrollcommand=scrollbar.set)
        user_guide = (
            "📖 CRYPTOSUITE PRO USER GUIDE\n\n"
            "GETTING STARTED:\n1. Choose an algorithm tab\n2. Enter your text\n3. Set parameters if needed\n4. Click Encrypt or Decrypt\n5. Copy results or Export\n\n"
            "TIPS: Save keys if you need to decrypt later. Classical ciphers are for learning only."
        )
        guide_text.insert("1.0", user_guide)
        guide_text.config(state="disabled")
        guide_text.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
    
    def show_about(self):
        about_text = (
            "🔐 CryptoSuite Pro v2.0\n\n"
            "Advanced Encryption & Decryption Tool\n\n"
            "FEATURES:\n• Multiple algorithms\n• Key management\n• Export/import\n\n"
            "This software is for educational purposes."
        )
        messagebox.showinfo("About CryptoSuite Pro", about_text)


# ---------------- Application Entry Point ---------------- #

def main():
    try:
        root = tk.Tk()
        app = ProfessionalCryptoApp(root)
        def on_closing():
            if messagebox.askokcancel("Quit", "Are you sure you want to exit ?"):
                root.destroy()
        root.protocol("WM_DELETE_WINDOW", on_closing)
        root.mainloop()
    except ImportError as e:
        print(f"Missing required library: {e}")
        print("Install: pip install cryptography pyperclip")
    except Exception as e:
        print(f"Application error: {e}")

if __name__ == "__main__":
    main()
