from Crypto.Cipher import AES


# sifruje 1 blok od 16 bajtova
def E(key, block):
    aes = AES.new(key, AES.MODE_ECB)
    return aes.encrypt(block)

# desifruje 1 blok od 16 bajtova
def D(key, block):
    aes = AES.new(key, AES.MODE_ECB)
    return aes.decrypt(block)

def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b)) # zip uzima 1. iz a i 1. iz b, pa 2. iz a i 2. iz b...

# padding do 16 bajta
def pad(data):
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n

# uklanja padding
def unpad(data):
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("Neispravan padding!")
    return data[:-n]

#-------------------------------------------------------------------------------------------------------

def ecb_encrypt(key, data):
    data = pad(data)
    result = b""
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        result += E(key, block)
    return result

def ecb_decrypt(key, data):
    result = b""
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        result += D(key, block)
    return unpad(result)

def cbc_encrypt(key, data, iv):
    data = pad(data)
    result = b""
    previous = iv
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        enc = E(key, xor(block, previous))
        result += enc
        previous = enc
    return result

def cbc_decrypt(key, data, iv):
    result = b""
    previous = iv
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        dec = D(key, block)
        result += xor(previous, dec)
        previous = block
    return unpad(result)

def ctr_encrypt(key, data, nonce):
    result = b""
    for i in range(0, len(data), 16):
        block = data[i:i+16]
        counter = i // 16       # 0, 1, 2...
        keystream = E(key, nonce + counter.to_bytes(8, "big"))
        result += xor(block, keystream)
    return result

ctr_decrypt = ctr_encrypt