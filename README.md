# AES-128 u ECB, CBC i CTR režimu

Konzolna aplikacija (Python) za šifrovanje i dešifrovanje AES-128 algoritmom u režimima ECB, CBC i CTR. 
Biblioteka (pycryptodome) se koristi samo za AES nad jednim blokom od 16 bajtova (`E` i `D` u `modes.py`); 
logika sva tri režima je samostalno implementirana.

# Fajlovi
- `modes.py` : `E`, `D`, `xor`, `pad`, `unpad` i režimi ECB, CBC, CTR
- `main.py` : konzolna aplikacija i testovi iz zadatka
- `photo.bmp` : BMP slika za tačku 4
- `requirements.txt` : `pycryptodome`

# Pokretanje
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

| Komanda -> Šta radi

| `python main.py encrypt --mode cbc --in file.txt --out file.enc` -> šifruje fajl 
    (`--mode` je ecb, cbc ili ctr); bez `--key` pravi i ispisuje nasumičan ključ
| `python main.py decrypt --mode cbc --key <32_hex_znaka> --in file.enc --out file_nazad.txt` -> dešifruje fajl
| `python main.py test-patterns` -> tačke 1-2
| `python main.py test-error` -> tačka 3
| `python main.py bmp photo.bmp` -> tačka 4, pravi `photo_ecb.bmp` i `photo_ctr.bmp`
| `python main.py benchmark` -> tačka 5

PRIMER: python main.py encrypt --mode cbc --key cafebabe12345678901234567890abcd --in file.txt --out file.enc
        python main.py decrypt --mode cbc --key cafebabe12345678901234567890abcd --in file.enc --out file_nazad.txt

Ključ je 32 heksadecimalna znaka (16 bajtova). U CBC režimu se IV (16 bajtova),
a u CTR režimu nonce (8 bajtova), upisuje na početak šifrovanog fajla.
CTR nema padding.

Spisak svih komandi: `python main.py --help`.




# Analiza

1. - 2. Identični blokovi. Plaintext je 100 identičnih blokova.
- ECB: 101 blok, 2 jedinstvena (100 istih + padding blok). Isti plaintext blok uvek daje isti šifrat.
- CBC: 101 blok, 101 jedinstven. U `E` ulazi `P[i] xor C[i-1]`, što je svaki put drugačije.
- CTR: 100 blokova, 100 jedinstvenih. U `E` ulazi brojač, različit za svaki blok.

ECB blocks:  101 unique:  2
CBC blocks:  101 unique:  101
CTR blocks:  100 unique:  100

3. Promena jednog bita šifrata (blok 23).
- ECB: pokvaren samo blok 23 (oko polovine bitova), jer prolazi kroz `D`.
- CBC: pokvaren blok 23 (npr. 68 bitova) i u bloku 24 tačno 1 bit, jer se `C[23]` tamo samo XOR-uje.
- CTR: promenjen samo 1 bit u bloku 23, jer šifrat ne ulazi u AES, samo u XOR.

ECB
Block 23 ; bit difference:  69
CBC
Block 23 ; bit difference:  68
Block 24 ; bit difference:  1
CTR
Block 23 ; bit difference:  1


4. BMP slika. Zaglavlje (offset iz bajtova 10-13) je neizmenjeno, šifrovani su pikseli.
U ECB režimu se šifruju samo pune celine od 16 bajtova, ostatak ostaje nešifrovan.
- `photo_ecb.bmp`: obrisi originala su vidljivi, jer isti pikseli daju iste blokove.
- `photo_ctr.bmp`: potpuno nasumičan šum.

5. Vreme (256 KB, prosek 5 merenja):

Mode       encrypt (s)         decrypt (s)
--------------------------------------------
ECB          0.22199              0.21526
CBC          0.24929              0.24593
CTR          0.24884              0.24604


6. Nezavisno šifrovanje blokova. ECB i CTR. 
U ECB-u `C[i] = E(P[i])`, a u CTR-u `C[i] = P[i] xor E(nonce||i)`, pa blok zavisi samo od svog ulaza (i brojača).
CBC šifrovanje je sekvencijalno (`C[i]` zavisi od `C[i-1]`), dok se CBC dešifrovanje
može raditi nezavisno po blokovima (`P[i]` zavisi samo od `C[i]` i `C[i-1]`).