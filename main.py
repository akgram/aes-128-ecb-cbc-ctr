import os
import modes
import time
import argparse

# 1. Šifrirati plain tekst koji se sastoji od 100 identičnih blokova veličine 16 bajtova primenom svakog od navedenih režima rada.
# 2. Uporediti blokove šifriranog teksta i identifikovati eventualne obrasce koji se ponavljaju.

# lista blokova od po 16 bajtova
def blocks(data):
    return [data[i:i+16] for i in range(0, len(data), 16)]

def test_patterns():
    key = os.urandom(16)
    iv = os.urandom(16)
    nonce = os.urandom(8)

    plain = b"A" * 16 * 100

    ecb = modes.ecb_encrypt(key, plain)
    cbc = modes.cbc_encrypt(key, plain, iv)
    ctr = modes.ctr_encrypt(key, plain, nonce)

    for mode, i in (("ECB", ecb), ("CBC", cbc), ("CTR", ctr)):
        b = blocks(i)
        print(mode, "blocks: ", len(b), "unique: ", len(set(b)))
#-------------------------------------------------------------------------------------------------

# 3. Promeniti jedan bit u jednom bloku šifriranog teksta i izvršiti dešifriranje tako modifikovanog 
#    šifriranog teksta primenom svakog od režima rada (tj. analizirati propagaciju greške za svaki režim rada)

def flip_bit(ct, block_idx):
    ct = bytearray(ct)
    ct[16 * block_idx] ^= 0x01 # menjam 1 bit u bloku block_idx
    return bytes(ct)

def bit_diff(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))

def test_error():
    key = os.urandom(16)
    iv = os.urandom(16)
    nonce = os.urandom(8)
    plain = b"A" * 16 * 100

    k = 23  # blok 23 u kojem menjam bit

    ecb = flip_bit(modes.ecb_encrypt(key, plain), k)
    cbc = flip_bit(modes.cbc_encrypt(key, plain, iv), k)
    ctr = flip_bit(modes.ctr_encrypt(key, plain, nonce), k)

    dec = {
        "ECB": modes.ecb_decrypt(key, ecb),
        "CBC": modes.cbc_decrypt(key, cbc, iv),
        "CTR": modes.ctr_decrypt(key, ctr, nonce)
    }

    original_blocks = blocks(plain)

    for mode, d in dec.items():
        print(mode)
        dec_blocks = blocks(d)

        for i in range(len(original_blocks)):
            n = bit_diff(original_blocks[i], dec_blocks[i])
            if n > 0:
                print("Block", i,";", "bit difference: ", n)

#-------------------------------------------------------------------------------------------------

# 4. Šifrirati bitmap (BMP) sliku primenom ECB i CTR režima rada, pri čemu treba sačuvati originalno 
#    zaglavlje slike i vizuelno prikazati šifrirane podatke o pikselima.

def bmp_test(path):
    key = os.urandom(16)
    nonce = os.urandom(8)

    data = open(path, "rb").read()
    offset = int.from_bytes(data[10:14], "little")
    header = data[:offset]
    pixels = data[offset:]

    n = len(pixels) - len(pixels) % 16
    enc_ecb = modes.ecb_encrypt(key, pixels[:n])[:n] + pixels[n:]

    enc_ctr = modes.ctr_encrypt(key, pixels, nonce)

    open("photo_ecb.bmp", "wb").write(header + enc_ecb)
    open("photo_ctr.bmp", "wb").write(header + enc_ctr)
    print("Saved: photo_ecb.bmp, photo_ctr.bmp")


#-------------------------------------------------------------------------------------------------

# 5. Izmeriti vreme šifriranja i dešifriranja različitih režima rada.

def measure(f, repeats=5):
    times = []
    for _ in range(repeats):
        start = time.perf_counter()
        f()
        times.append(time.perf_counter() - start)

    return sum(times) / len(times)

def benchmark():
    key = os.urandom(16)
    iv = os.urandom(16)
    nonce = os.urandom(8)
    data = os.urandom(256 * 1024)  # 256 KB

    # sifrovanje podataka sada da bih za desifrovanje merio samo vreme desifrovanja
    ecb_data = modes.ecb_encrypt(key, data)
    cbc_data = modes.cbc_encrypt(key, data, iv)
    ctr_data = modes.ctr_encrypt(key, data, nonce)

    rezimi = {
        "ECB" : (lambda: modes.ecb_encrypt(key, data), lambda: modes.ecb_decrypt(key, ecb_data)),
        "CBC" : (lambda: modes.cbc_encrypt(key, data, iv), lambda: modes.cbc_decrypt(key, cbc_data, iv)),
        "CTR" : (lambda: modes.ctr_encrypt(key, data, nonce), lambda: modes.ctr_decrypt(key, ctr_data, nonce)),
    }

    print("Mode       encrypt (s)         decrypt (s)")
    print("--------------------------------------------")
    for ime, (enc, dec) in rezimi.items():
        print(ime, "        ", round(measure(enc), 5), "            ", round(measure(dec), 5))


#-------------------------------------------------------------------------------------------------

# 6. Utvrditi koji režimi rada omogućavaju nezavisno šifriranje pojedinačnih blokova podataka.

#    Odgovor: ECB i CTR.


def encrypt_file(mode, key, input_path, output_path):
    data = open(input_path, "rb").read()

    if mode == "ecb":
        out = modes.ecb_encrypt(key, data)
    elif mode == "cbc":
        iv = os.urandom(16)
        out = iv + modes.cbc_encrypt(key, data, iv)
    elif mode == "ctr":
        nonce = os.urandom(8)
        out = nonce + modes.ctr_encrypt(key, data, nonce)
    open(output_path, "wb").write(out)

def decrypt_file(mode, key, input_path, output_path):
    data = open(input_path, "rb").read()

    if mode == "ecb":
        out = modes.ecb_decrypt(key, data)
    elif mode == "cbc":
        iv = data[:16]
        out = modes.cbc_decrypt(key, data[16:], iv)
    elif mode == "ctr":
        nonce = data[:8]
        out = modes.ctr_encrypt(key, data[8:], nonce)
    open(output_path, "wb").write(out)

def get_key(hex_key):
    key = bytes.fromhex(hex_key)
    if len(key) != 16:
        raise SystemExit("The key must be 16 bytes long.")
    return key

def main():
    parser = argparse.ArgumentParser(description="AES-128 u ECB, CBC i CTR")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="sifruj fajl")
    enc.add_argument("--mode", choices=["ecb", "cbc", "ctr"], required=True)
    enc.add_argument("--key", help="kljuc kao 32 hex znaka; ako se izostavi, pravi se nasumican")
    enc.add_argument("--in", dest="in_path", required=True)
    enc.add_argument("--out", dest="out_path", required=True)

    dec = sub.add_parser("decrypt", help="desifruj fajl")
    dec.add_argument("--mode", choices=["ecb", "cbc", "ctr"], required=True)
    dec.add_argument("--key", required=True, help="kljuc kao 32 hex znaka")
    dec.add_argument("--in", dest="in_path", required=True)
    dec.add_argument("--out", dest="out_path", required=True)

    sub.add_parser("test-patterns", help="tacke 1-2: 100 identicnih blokova")
    sub.add_parser("test-error", help="tacka 3: promena jednog bita")

    bmp = sub.add_parser("bmp", help="tacka 4: sifrovanje BMP slike")
    bmp.add_argument("path", help="putanja do 24-bitne BMP slike")

    sub.add_parser("benchmark", help="tacka 5: merenje vremena")

    args = parser.parse_args()

    if args.command == "encrypt":
        if args.key:
            key = get_key(args.key)
        else:
            key = os.urandom(16)
            print("Random key (save it):", key.hex())
        encrypt_file(args.mode, key, args.in_path, args.out_path)
        print("Encrypted:", args.out_path)

    elif args.command == "decrypt":
        decrypt_file(args.mode, get_key(args.key), args.in_path, args.out_path)
        print("Decrypted:", args.out_path)
    elif args.command == "test-patterns":
        test_patterns()
    elif args.command == "test-error":
        test_error()
    elif args.command == "bmp":
        bmp_test(args.path)
    elif args.command == "benchmark":
        benchmark()

if __name__ == "__main__":
    main()