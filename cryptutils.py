from Crypto.Cipher import AES


def check_cbcpad(c: bytes, IV: bytes) -> int:
    """
    Oracle for checking if a given ciphertext has correct CBC-padding.
    That is, it checks that the last n bytes all have the value n.

    Args:
        c: The ciphertext to be checked. Note: the key is supposed to be
        known just by the oracle.
        IV: The initialization vector used in the encryption.

    Returns:
        1: If the pad is correct.
        0: If the pad is incorrect.
    """
    ko = b"Sfantul Gheorghe"
    m = aes_dec_cbc(ko, c, IV)
    lm = len(m)
    lb = m[lm - 1]

    if lb == 0 or lb > lm:
        return 0

    for k in range(lb):
        if m[lm - 1 - k] != lb:
            return 0

    return 1


def aes_enc(k: bytes, m: bytes) -> bytes:
    """
    Encrypt a message m with a key k in ECB mode using AES as follows:
        c = AES(k, m)

    Args:
        m: Bytestring multiple of 16 bytes (i.e. a sequence of characters
            such as 'Hello...' or '\x02\x04...').
        k: Bytestring of length exactly 16 bytes.

    Returns:
        c: The bytestring ciphertext.
    """
    aes = AES.new(k, AES.MODE_ECB)
    c = aes.encrypt(m)

    return c


def aes_dec(k: bytes, c: bytes) -> bytes:
    """
    Decrypt a ciphertext c with a key k in ECB mode using AES as follows:
        m = AES(k, c)

    Args:
        c: Bytestring multiple of 16 bytes (i.e. a sequence of characters
            such as 'Hello...' or '\x02\x04...').
        k: Bytestring of length exactly 16 bytes.

    Returns:
        m: The bytestring message.
    """
    aes = AES.new(k, AES.MODE_ECB)
    m = aes.decrypt(c)

    return m


def aes_enc_cbc(k: bytes, m: bytes, iv: bytes) -> bytes:
    """
    Encrypt a message m with a key k in CBC mode using AES as follows:
        c = AES(k, m)

    Args:
        m: Bytestring multiple of 16 bytes (i.e. a sequence of characters
            such as 'Hello...' or '\x02\x04...').
        k: Bytestring of length exactly 16 bytes.
        iv: Bytestring of length exactly 16 bytes.

    Returns:
        c: The bytestring ciphertext.
    """
    aes = AES.new(k, AES.MODE_CBC, iv)
    c = aes.encrypt(m)

    return c


def aes_dec_cbc(k: bytes, c: bytes, iv: bytes) -> bytes:
    """
    Decrypt a ciphertext c with a key k in CBC mode using AES as follows:
        m = AES(k, c)

    Args:
        c: Bytestring multiple of 16 bytes (i.e. a sequence of characters
            such as 'Hello...' or '\x02\x04...').
        k: Bytestring of length exactly 16 bytes.
        iv: Bytestring of length exactly 16 bytes.

    Returns:
        m: The bytestring message.
    """
    aes = AES.new(k, AES.MODE_CBC, iv)
    m = aes.decrypt(c)

    return m
