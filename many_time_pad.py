"""
Lab 1C - Many Time Pad attack
All 13 messages were encrypted with the SAME keystream, so:
    c1 XOR c2 = (p1 XOR k) XOR (p2 XOR k) = p1 XOR p2
The key cancels out, and we can recover it using properties of English text.
"""

# ---------- Load the 13 hex ciphertexts (one per line) ----------
with open("ciphertexts.txt") as f:
    ciphertexts = [bytes.fromhex(line.strip()) for line in f if line.strip()]

target = ciphertexts[12]          # Message 13 = the one we must decode
key_len = len(target)             # we only need the key as long as Message 13


def is_text(b):
    """Letters or a space count as 'looks like English'."""
    return chr(b).isalpha() or b == 0x20


def show(key, label):
    """Decrypt every message with the current key guess and print it."""
    print(f"\n===== {label} =====")
    for i, c in enumerate(ciphertexts, 1):
        out = ""
        for j in range(min(len(c), len(key))):
            p = c[j] ^ key[j]
            out += chr(p) if 32 <= p < 127 else "_"
        print(f"{i:2}: {out}")


# ---------- Stage 1: the space trick ----------
# space (0x20) XOR letter = the same letter with its case flipped.
# For each position, assume message m has a space there -> key = c ^ 0x20.
# Keep the guess that makes the most messages decrypt to letters/spaces.
key = bytearray(key_len)
for pos in range(key_len):
    best_score = -1
    for c in ciphertexts:
        if len(c) <= pos:
            continue
        guess = c[pos] ^ 0x20
        score = sum(is_text(d[pos] ^ guess) for d in ciphertexts if len(d) > pos)
        if score > best_score:
            best_score, key[pos] = score, guess

show(key, "Stage 1 - statistical guess (some noise expected)")


# ---------- Stage 2: crib dragging ----------
# Stage 1 output read: " he Web as I envisage7 it we have not seen it yet T'e future..."
# Fix the obvious errors by hand. Each known plaintext char gives a key byte:
#     key = ciphertext XOR plaintext
crib = b"The Web as I envisaged it we have not seen it yet The future is still so much bigger than the past Tim Berners-Lee"
key = bytes(c ^ p for c, p in zip(target, crib))

show(key, "Stage 2 - key recovered from the Message 13 crib")


# ---------- Stage 3: verification ----------
# If the crib is right, ALL the other messages must also decrypt to clean English.
clean = all(all(32 <= c[j] ^ key[j] < 127 for j in range(min(len(c), key_len)))
            for c in ciphertexts)
print("\nAll 13 messages decrypt to readable text:", clean)
print("\nSecret message (Message 13):")
print(bytes(c ^ k for c, k in zip(target, key)).decode())
