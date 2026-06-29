# ============================================================
# Task 4: File Protection Utility (Encrypt & Decrypt)
# Internship: VirtualWorks by Emogi | Cyber Security
# Author: Kalle Johnknox | ID: task4
# ============================================================

import os
import sys
import base64
import hashlib
import hmac
import struct
import time


# ── Simple XOR + Key Stretching Encryption (no external libs) ──

def derive_key(password: str, salt: bytes, iterations: int = 100000) -> bytes:
    """Derives a 32-byte key from a password using PBKDF2-like stretching."""
    key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
    return key


def xor_encrypt_decrypt(data: bytes, key: bytes) -> bytes:
    """XOR cipher using a stretched key — same function for encrypt and decrypt."""
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def compute_hmac(data: bytes, key: bytes) -> bytes:
    """Computes HMAC-SHA256 for integrity checking."""
    return hmac.new(key, data, hashlib.sha256).digest()


def encrypt_file(input_path: str, output_path: str, password: str) -> bool:
    """
    Encrypts a file using XOR cipher with PBKDF2 key derivation.
    Format: [MAGIC(8)] [SALT(16)] [IV(8)] [HMAC(32)] [ENCRYPTED_DATA]
    """
    MAGIC = b'VWXCRYPT'  # VirtualWorks Encrypted file signature

    try:
        with open(input_path, 'rb') as f:
            plaintext = f.read()

        # Generate random salt and derive key
        salt = os.urandom(16)
        key = derive_key(password, salt)

        # Add integrity tag before encrypting
        timestamp = struct.pack('>Q', int(time.time()))
        data_to_encrypt = timestamp + plaintext

        # Encrypt
        encrypted = xor_encrypt_decrypt(data_to_encrypt, key)

        # Compute HMAC over encrypted data for integrity
        mac = compute_hmac(encrypted, key)

        # Write output file
        with open(output_path, 'wb') as f:
            f.write(MAGIC)
            f.write(salt)
            f.write(mac)
            f.write(encrypted)

        original_size = len(plaintext)
        protected_size = os.path.getsize(output_path)
        print(f"\n  ✅ File encrypted successfully!")
        print(f"  📁 Original  : {input_path} ({original_size} bytes)")
        print(f"  🔒 Protected : {output_path} ({protected_size} bytes)")
        return True

    except FileNotFoundError:
        print(f"\n  ❌ Error: File '{input_path}' not found.")
        return False
    except Exception as e:
        print(f"\n  ❌ Encryption error: {e}")
        return False


def decrypt_file(input_path: str, output_path: str, password: str) -> bool:
    """
    Decrypts a file encrypted by encrypt_file().
    Verifies HMAC integrity before decrypting.
    """
    MAGIC = b'VWXCRYPT'
    MAGIC_LEN = 8
    SALT_LEN = 16
    HMAC_LEN = 32

    try:
        with open(input_path, 'rb') as f:
            file_data = f.read()

        # Verify magic header
        if file_data[:MAGIC_LEN] != MAGIC:
            print("\n  ❌ Error: This file was not encrypted by this utility or is corrupted.")
            return False

        # Parse components
        offset = MAGIC_LEN
        salt = file_data[offset:offset + SALT_LEN]
        offset += SALT_LEN
        stored_mac = file_data[offset:offset + HMAC_LEN]
        offset += HMAC_LEN
        encrypted_data = file_data[offset:]

        # Derive key from password + salt
        key = derive_key(password, salt)

        # Verify HMAC integrity
        expected_mac = compute_hmac(encrypted_data, key)
        if not hmac.compare_digest(stored_mac, expected_mac):
            print("\n  ❌ Error: Wrong password or file has been tampered with!")
            return False

        # Decrypt
        decrypted_with_ts = xor_encrypt_decrypt(encrypted_data, key)

        # Strip timestamp (first 8 bytes)
        timestamp_bytes = decrypted_with_ts[:8]
        plaintext = decrypted_with_ts[8:]
        ts = struct.unpack('>Q', timestamp_bytes)[0]
        encrypted_on = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts))

        # Write decrypted output
        with open(output_path, 'wb') as f:
            f.write(plaintext)

        print(f"\n  ✅ File decrypted successfully!")
        print(f"  🔒 Protected : {input_path}")
        print(f"  📁 Restored  : {output_path} ({len(plaintext)} bytes)")
        print(f"  🕐 Encrypted On : {encrypted_on}")
        return True

    except FileNotFoundError:
        print(f"\n  ❌ Error: File '{input_path}' not found.")
        return False
    except Exception as e:
        print(f"\n  ❌ Decryption error: {e}")
        return False


def get_password(confirm=False) -> str:
    """Prompts for a password with optional confirmation."""
    import getpass
    password = getpass.getpass("  🔑 Enter password: ")
    if not password:
        print("  ⚠️  Password cannot be empty.")
        return ""
    if confirm:
        confirm_pwd = getpass.getpass("  🔑 Confirm password: ")
        if password != confirm_pwd:
            print("  ❌ Passwords do not match.")
            return ""
    return password


def demo_mode():
    """Creates a sample file, encrypts it, and decrypts it to demonstrate."""
    demo_input = "/tmp/vwx_demo_input.txt"
    demo_encrypted = "/tmp/vwx_demo_encrypted.vwx"
    demo_decrypted = "/tmp/vwx_demo_decrypted.txt"
    demo_password = "Demo@VirtualWorks2026"

    # Create demo file
    with open(demo_input, 'w') as f:
        f.write("VirtualWorks Internship - File Protection Demo\n")
        f.write("This file contains sensitive information.\n")
        f.write("After encryption, its contents are unreadable without the correct password.\n")
        f.write("Student: Kalle Johnknox | Task: task4 | Date: 2026\n")

    print(f"\n  📄 Demo file created: {demo_input}")
    print(f"  🔑 Demo password   : {demo_password}")

    print("\n  [STEP 1] Encrypting...")
    if encrypt_file(demo_input, demo_encrypted, demo_password):
        print("\n  [STEP 2] Decrypting...")
        if decrypt_file(demo_encrypted, demo_decrypted, demo_password):
            with open(demo_decrypted, 'r') as f:
                content = f.read()
            print(f"\n  📋 Decrypted content preview:\n")
            for line in content.splitlines():
                print(f"     {line}")

    print(f"\n  Demo files: {demo_input}, {demo_encrypted}, {demo_decrypted}")


def main():
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║        FILE PROTECTION UTILITY                      ║")
    print("║        VirtualWorks by Emogi | Cyber Security       ║")
    print("╚══════════════════════════════════════════════════════╝")
    print("\nThis tool encrypts files to protect sensitive data and")
    print("restores them when needed using a password.\n")

    while True:
        print("Options:")
        print("  1. Encrypt a file")
        print("  2. Decrypt a file")
        print("  3. Run Demo")
        print("  4. Quit")

        choice = input("\nEnter choice (1/2/3/4): ").strip()

        if choice == '4' or choice.lower() == 'quit':
            print("\n👋 Goodbye! Keep your files protected.")
            break

        elif choice == '3':
            print("\n--- RUNNING DEMO ---")
            demo_mode()

        elif choice == '1':
            print("\n🔒 ENCRYPT FILE")
            print("-" * 40)
            input_path = input("  Input file path  : ").strip()
            output_path = input("  Output file path (leave blank for auto): ").strip()
            if not output_path:
                output_path = input_path + ".vwx"
            password = get_password(confirm=True)
            if password:
                encrypt_file(input_path, output_path, password)

        elif choice == '2':
            print("\n🔓 DECRYPT FILE")
            print("-" * 40)
            input_path = input("  Encrypted file path : ").strip()
            output_path = input("  Output file path (leave blank for auto): ").strip()
            if not output_path:
                output_path = input_path.replace('.vwx', '') if input_path.endswith('.vwx') else input_path + ".decrypted"
            password = get_password(confirm=False)
            if password:
                decrypt_file(input_path, output_path, password)

        else:
            print("⚠️  Invalid choice.\n")
            continue

        print()
        again = input("Perform another operation? (yes/no): ").strip().lower()
        if again not in ('yes', 'y'):
            print("\n👋 Goodbye! Your data stays protected.")
            break
        print()


if __name__ == "__main__":
    main()
