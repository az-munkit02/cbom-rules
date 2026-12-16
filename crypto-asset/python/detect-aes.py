from cryptography.fernet import Fernet


def aes_use(key):
    # ruleid: python-fernet
    Fernet(key)  # message: AES-128-CBC (Fernet)
