#!/usr/bin/env python3
import binascii

from cryptutils import check_cbcpad
from util import hexxor

BLOCK_SIZE = 16


def decryptblock(block: bytes) -> bytes:
    """
    Recover DEC(k, block), the intermediate state before the CBC XOR, using only the padding oracle.
    """
    zeroing_iv = [0] * BLOCK_SIZE

    for pad_val in range(1, BLOCK_SIZE + 1):
        padding_iv = [pad_val ^ b for b in zeroing_iv]

        for candidate in range(256):
            padding_iv[-pad_val] = candidate

            if check_cbcpad(block, bytes(padding_iv)):
                if pad_val == 1:
                    # Rule out a false positive (e.g. a block ending in 02 02):
                    # changing the penultimate byte must keep the pad valid
                    padding_iv[-2] ^= 1
                    if not check_cbcpad(block, bytes(padding_iv)):
                        continue
                break
        else:
            raise ValueError("No valid padding byte found")

        zeroing_iv[-pad_val] = candidate ^ pad_val

    return bytes(zeroing_iv)


def decrypt(iv: bytes, ct: bytes) -> bytes:
    """
    Recover the padded plaintext of a CBC ciphertext, block by block.
    """
    result = b""
    prev = iv

    for i in range(0, len(ct), BLOCK_SIZE):
        block = ct[i : i + BLOCK_SIZE]
        dec = decryptblock(block)
        result += bytes.fromhex(hexxor(prev.hex(), dec.hex()))
        prev = block

    return result


def main():
    IV = b"Hristos a inviat"

    # Find the message corresponding to this ciphertext by using the cbc-padding attack
    c = b"553b43d4b821332868fece8149eea14a2b0a98c7bed43cc1cf75f4e778cb315dc1d928d0340e0aab4900ca8af9adaee761e2affa3e9996d81483e950b913492b"
    ct = binascii.unhexlify(c)

    # Check correct padding
    print("Oracle check of pad = " + str(check_cbcpad(ct, IV)))

    padded = decrypt(IV, ct)
    message = padded[: -padded[-1]]
    print(f"Recovered message: {message}")


if __name__ == "__main__":
    main()
