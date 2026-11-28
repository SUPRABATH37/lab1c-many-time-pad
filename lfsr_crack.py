#!/usr/bin/env python3
"""
Lab 18 - Breaking an LFSR PRNG stream cipher (CSS-style known-plaintext attack)

The cipher (from the lab diagram):
  * Register 1: 12 bits long, feedback taps at bits 2 and 7
  * Register 2: 19 bits long, feedback taps at bits 5 and 11
  * Each clock both registers shift right and output 1 bit; 8 clocks -> 1 byte each.
  * random keystream byte = (output1 + output2) mod 255
  * flag.enc = flag.png XOR keystream

The key is the two registers' initial states: 12 + 19 = 31 secret bits.
Brute forcing all 2^31 is slow. Instead we use the fixed PNG header as known
plaintext and the CSS "divide and conquer" trick:
  1. Brute force ONLY register 1 (12 bits = 4096 states).
  2. For each guess, the keystream tells us what register 2 MUST output,
     and those output bits ARE register 2's state - so we reconstruct it for free.
  3. Verify against the whole known header; only the true key fits.
"""

# ---- known plaintext: every PNG starts with these 16 bytes -------------------
PNG_SIG   = bytes([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A])      # PNG signature
IHDR_HEAD = bytes([0x00,0x00,0x00,0x0D,0x49,0x48,0x44,0x52])      # IHDR length(13)+"IHDR"
KNOWN_PLAINTEXT = PNG_SIG + IHDR_HEAD

enc = open("flag.enc", "rb").read()
# keystream = ciphertext XOR plaintext, for the bytes we know
KS = [c ^ p for c, p in zip(enc[:16], KNOWN_PLAINTEXT)]

# ---- LFSR parameters (taps are the lab's "bit N", counted 1-based from left) --
N1, TAPS1 = 12, [2-1, 7-1]        # -> indices 1, 6
N2, TAPS2 = 19, [5-1, 11-1]       # -> indices 4, 10

def lfsr_bytes(state, taps, n, nbytes):
    """Clock a Fibonacci LFSR, returning `nbytes` output bytes.
    Output bit = rightmost cell; feedback (XOR of taps) shifts in on the left.
    8 output bits are packed LSB-first into each byte."""
    s = state[:]
    out = []
    for _ in range(nbytes):
        byte = 0
        for i in range(8):
            bit = s[n-1]                       # output the rightmost cell
            fb = 0
            for t in taps:
                fb ^= s[t]                     # feedback = XOR of tapped cells
            s = [fb] + s[:n-1]                 # shift right, feedback enters left
            byte |= bit << i                   # pack LSB-first
        out.append(byte)
    return out

def bits_lsb(byte):
    return [(byte >> i) & 1 for i in range(8)]

def int_to_state(value, n):
    return [(value >> (n-1-i)) & 1 for i in range(n)]

def state_to_int(state):
    return int("".join(map(str, state)), 2)

# ---- the attack --------------------------------------------------------------
def crack():
    for s1int in range(1, 1 << N1):                     # every non-zero reg1 state
        s1 = int_to_state(s1int, N1)
        A = lfsr_bytes(s1, TAPS1, N1, 16)               # reg1's output bytes

        # what reg2 must output so that (A_i + B_i) mod 255 == KS_i
        Bneed = [(KS[i] - A[i]) % 255 for i in range(16)]

        # reg2's first 19 output bits ARE its initial state (output order).
        # With output=rightmost + shift-right, init[j] = out[N2-1-j].
        outbits = []
        for b in Bneed[:3]:
            outbits += bits_lsb(b)
        outbits = outbits[:N2]
        s2 = [outbits[N2-1-j] for j in range(N2)]

        # verify this reg2 reproduces every known keystream byte
        B = lfsr_bytes(s2, TAPS2, N2, 16)
        if all((A[i] + B[i]) % 255 == KS[i] % 255 for i in range(16)):
            return s1int, state_to_int(s2), s1, s2
    return None

def decrypt(s1, s2):
    A = lfsr_bytes(s1, TAPS1, N1, len(enc))
    B = lfsr_bytes(s2, TAPS2, N2, len(enc))
    ks = [(a + b) % 255 for a, b in zip(A, B)]
    return bytes(c ^ k for c, k in zip(enc, ks))

if __name__ == "__main__":
    print(f"[*] flag.enc is {len(enc)} bytes")
    print(f"[*] Known keystream (first 16 bytes): {bytes(KS).hex()}")
    print("[*] Brute forcing register 1 (4096 states) and deriving register 2...")

    result = crack()
    if not result:
        print("[-] No key found - check the bit convention.")
        raise SystemExit(1)

    s1int, s2int, s1, s2 = result
    print("\n[+] KEY RECOVERED")
    print(f"    Register 1 (12-bit): {s1int:5d}  = {''.join(map(str,s1))}")
    print(f"    Register 2 (19-bit): {s2int:7d}  = {''.join(map(str,s2))}")

    pt = decrypt(s1, s2)
    ok = pt[:8] == PNG_SIG and b"IEND" in pt
    open("flag.png", "wb").write(pt)
    print(f"\n[+] Decrypted and wrote flag.png  (valid PNG: {ok})")
    print("[+] Open flag.png to read the flag.")
