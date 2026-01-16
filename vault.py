import os
import json
import base64
import getpass
import secrets
import string

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.fernet import Fernet, InvalidToken

VAULT_FILE = "vault.enc"


# ----------------------------
# Crypto helpers
# ----------------------------

def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a Fernet key from the master password + salt using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200_000,
    )
    key = kdf.derive(master_password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def encrypt_vault_data(vault_dict: dict, master_password: str, salt: bytes) -> bytes:
    """Encrypt the vault dict -> ciphertext bytes."""
    f = Fernet(derive_key(master_password, salt))
    plaintext = json.dumps(vault_dict).encode("utf-8")
    return f.encrypt(plaintext)


def decrypt_vault_data(ciphertext: bytes, master_password: str, salt: bytes) -> dict:
    """Decrypt ciphertext -> vault dict (raises InvalidToken if password wrong)."""
    f = Fernet(derive_key(master_password, salt))
    plaintext = f.decrypt(ciphertext)
    return json.loads(plaintext.decode("utf-8"))


# ----------------------------
# File I/O helpers
# vault.enc stores JSON: {"salt": "...", "ciphertext": "..."}
# ----------------------------

def load_payload_raw() -> dict:
    with open(VAULT_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_vault(vault: dict, master_password: str) -> None:
    # Keep same salt if vault file already exists, otherwise create a new salt
    if os.path.exists(VAULT_FILE):
        payload = load_payload_raw()
        salt = base64.b64decode(payload["salt"])
    else:
        salt = os.urandom(16)

    ciphertext = encrypt_vault_data(vault, master_password, salt)

    payload = {
        "salt": base64.b64encode(salt).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
    }

    with open(VAULT_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def load_vault(master_password: str) -> dict:
    if not os.path.exists(VAULT_FILE):
        return {}

    payload = load_payload_raw()
    salt = base64.b64decode(payload["salt"])
    ciphertext = base64.b64decode(payload["ciphertext"])

    return decrypt_vault_data(ciphertext, master_password, salt)


# ----------------------------
# Vault features
# Data model: site -> {"username": "...", "password": "..."}
# ----------------------------

def add_entry(vault: dict) -> None:
    site = input("Website/App: ").strip().lower()
    username = input("Username/Email: ").strip()
    password = getpass.getpass("Password (hidden): ").strip()

    if site in vault:
        overwrite = input("Entry exists. Overwrite? (y/n): ").strip().lower()
        if overwrite != "y":
            print("Cancelled.")
            return

    vault[site] = {"username": username, "password": password}
    print(f"Saved entry for '{site}'.")


def get_entry(vault: dict) -> None:
    site = input("Website/App to look up: ").strip().lower()
    entry = vault.get(site)

    if not entry:
        print("Not found.")
        return

    print(f"Site: {site}")
    print(f"Username: {entry['username']}")
    reveal = input("Reveal password? (y/n): ").strip().lower()
    if reveal == "y":
        print(f"Password: {entry['password']}")


def delete_entry(vault: dict) -> None:
    site = input("Website/App to delete: ").strip().lower()
    if site in vault:
        del vault[site]
        print("Deleted.")
    else:
        print("Not found.")


def list_sites(vault: dict) -> None:
    if not vault:
        print("Vault is empty.")
        return

    print("Saved sites:")
    for site in sorted(vault.keys()):
        print("-", site)


def generate_password() -> None:
    length_str = input("Length (e.g., 16): ").strip()
    if not length_str.isdigit():
        print("Please enter a number.")
        return

    length = int(length_str)
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{};:,.?/"

    pwd = "".join(secrets.choice(alphabet) for _ in range(length))
    print("Generated password:")
    print(pwd)


# ----------------------------
# Main
# ----------------------------

def main():
    print("=== Encrypted Password Vault ===")

    master_password = getpass.getpass("Master password: ").strip()

    try:
        vault = load_vault(master_password)
    except InvalidToken:
        print("Wrong master password.")
        return
    except Exception:
        print("Vault file is corrupted/unreadable.")
        return

    while True:
        print("\nMenu")
        print("1) Add entry")
        print("2) Get entry")
        print("3) Delete entry")
        print("4) List sites")
        print("5) Generate password")
        print("6) Save & exit")

        choice = input("> ").strip()

        if choice == "1":
            add_entry(vault)
        elif choice == "2":
            get_entry(vault)
        elif choice == "3":
            delete_entry(vault)
        elif choice == "4":
            list_sites(vault)
        elif choice == "5":
            generate_password()
        elif choice == "6":
            save_vault(vault, master_password)
            print("Saved. Bye.")
            break
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
