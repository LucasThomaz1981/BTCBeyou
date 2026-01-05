import os
import sys
import hashlib
import base58
import ecdsa

def derive_and_check(seed_hex, start_idx, end_idx, target_h160, target_addr):
    print(f"Worker processando de {start_idx} ate {end_idx}...")
    
    for i in range(start_idx, end_idx):
        # Testamos os dois tipos de derivação Electrum 1.x (Recebimento e Troco)
        for change in [0, 1]:
            sequence = f"{i}:{change}:{seed_hex}".encode('ascii')
            priv_hex = hashlib.sha256(hashlib.sha256(sequence).digest()).digest().hex()
            
            # Gerar Chave Pública e Hash160
            sk = ecdsa.SigningKey.from_string(bytes.fromhex(priv_hex), curve=ecdsa.SECP256k1)
            vk = sk.get_verifying_key()
            
            # 2013 usava chaves NÃO COMPRIMIDAS (04 + X + Y)
            pub_uncompressed = b'\x04' + vk.to_string()
            h160 = hashlib.new('ripemd160', hashlib.sha256(pub_uncompressed).digest()).hexdigest()

            if h160 == target_h160:
                print(f"\n🎯 ENCONTRADO NO ÍNDICE {i}!")
                # Converte para WIF
                prefix = b'\x80' + bytes.fromhex(priv_hex)
                checksum = hashlib.sha256(hashlib.sha256(prefix).digest()).digest()[:4]
                wif = base58.b58encode(prefix + checksum).decode()
                print(f"CHAVE PRIVADA WIF: {wif}")
                sys.exit(0)

if __name__ == "__main__":
    worker_id = int(sys.argv[1])
    batch_size = int(sys.argv[2])
    
    seed = os.getenv("SEED_MASTER")
    target_h160 = os.getenv("TARGET_HASH160")
    target_addr = os.getenv("TARGET_ADDR")
    
    start = worker_id * batch_size
    end = start + batch_size
    derive_and_check(seed, start, end, target_h160, target_addr)
