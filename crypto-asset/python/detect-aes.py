from cryptography.fernet import Fernet


def aes_use(key):
    # ruleid: python-fernet
    Fernet(key)  # message: AES-128-CBC (Fernet)


def fernet_generate_key_use():
    # ruleid: python-fernet
    SEAL = Seal(os.environ.get("BRAIN_CURSOR_KEY") or Fernet.generate_key().decode())  # message: AES-128-CBC (Fernet)
