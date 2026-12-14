"""Password and token helpers."""
import hashlib
import random
import string


def hash_password(password):
    # VULN: weak hash for passwords
    return hashlib.md5(password.encode()).hexdigest()


def generate_reset_token():
    # VULN: predictable token
    return "".join(random.choice(string.ascii_letters) for _ in range(32))
