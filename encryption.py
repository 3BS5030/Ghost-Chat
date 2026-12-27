import os
import base64
from typing import List, Tuple
# تأكد من وجود ملف xor_crypto.py بجانب هذا الملف
from xor_crypto import xor_encrypt, xor_decrypt

def b_to_hex(data: bytes) -> str:
    """Helper function to format bytes as a spaced hex string for logging."""
    return data.hex(' ') if data else "''"

class AdaptiveFeistelRC4:
    def __init__(self, master_key: str, verbose: bool = False):
        self.master_key = master_key.encode('utf-8')
        self.key_str = master_key 
        self.dynamic_sbox = None
        self.rc4_state = None
        self.verbose = verbose
        self._log("--- 🔑 Initializing Crypto Object ---")
        self.initialize()
    
    def _log(self, *args):
        if self.verbose:
            print(f"[LOG]  ", *args)

    def initialize(self):
        self._log("Phase 1: Key Expansion and S-box Generation...")
        sbox, state = self.key_expansion(self.master_key)
        
        self.dynamic_sbox = sbox
        self.rc4_state = state
        self._log(f"Dynamic 4-bit S-Box (64 entries): {self.dynamic_sbox}")
    
    def key_expansion(self, master_key: bytes) -> Tuple[List[int], List[int]]:
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + master_key[i % len(master_key)]) % 256
            S[i], S[j] = S[j], S[i]
        dynamic_sbox = []
        for i in range(64):
            val = (S[(i * 4) % 256] ^ S[(i * 4 + 1) % 256] ^ 
                   S[(i * 4 + 2) % 256] ^ S[(i * 4 + 3) % 256]) & 0x0F
            dynamic_sbox.append(val)
        return dynamic_sbox, S
    
    def xor_blocks(self, a: bytes, b: bytes) -> bytes:
        return bytes(x ^ y for x, y in zip(a, b))
    
    def pad_data(self, data: bytes) -> bytes:
        block_size = 8
        if len(data) % block_size == 0:
            return data
        padding = block_size - (len(data) % block_size)
        padded_data = data + bytes([padding] * padding)
        return padded_data
    
    def unpad_data(self, data: bytes) -> bytes:
        if not data: return data
        padding = data[-1]
        
        if padding > len(data) or padding == 0 or padding > 8:
            self._log(f"  unpad_data: Invalid padding ({padding}). Returning as-is.")
            return data
        if data[-padding:] != bytes([padding] * padding):
            self._log(f"  unpad_data: Inconsistent padding. Returning as-is.")
            return data
            
        return data[:-padding]
    
    def gf_multiply(self, a: int, b: int) -> int:
        result = 0
        for _ in range(8):
            if b & 1: result ^= a
            carry = a & 0x80
            a = (a << 1) & 0xFF
            if carry: a ^= 0x1B
            b >>= 1
        return result & 0xFF
    
    def simple_mix_columns(self, data: bytes) -> bytes:
        result = bytearray()
        for i in range(0, len(data), 2):
            if i + 1 < len(data):
                a, b = data[i], data[i + 1]
                new_a = self.gf_multiply(a, 2) ^ self.gf_multiply(b, 3)
                new_b = self.gf_multiply(a, 1) ^ self.gf_multiply(b, 2)
                result.extend([new_a, new_b])
            else:
                result.append(data[i])
        return bytes(result)
    
    def bit_permutation(self, data: bytes) -> bytes:
        result = bytearray()
        for byte in data:
            permuted = ((byte << 2) | (byte >> 6)) & 0xFF
            result.append(permuted)
        return bytes(result)

    def f_function(self, data: bytes, round_num: int) -> bytes:
        # 1. S-Box
        substituted = bytearray()
        for i, byte in enumerate(data):
            high_6bits = byte >> 2
            low_2bits = byte & 0x03
            sbox_val = self.dynamic_sbox[high_6bits % 64] 
            result_byte = (sbox_val << 2) | low_2bits     
            
            # --- تم التصحيح هنا: إزالة الحرف 'ؤ' واستبداله بالصيغة الصحيحة 02x ---
            self._log(f"      [S-Box] Byte {i}: {byte:02x} -> High={high_6bits:02x}, Low={low_2bits:02x} -> SBox[{high_6bits:02x}]={sbox_val:02x} -> Out={result_byte:02x}")
            
            substituted.append(result_byte)
        
        # 2. Mix Columns & 3. Permutation
        mixed = self.simple_mix_columns(bytes(substituted))
        permuted = self.bit_permutation(mixed)
        return permuted
    
    def enhanced_feistel_encrypt(self, data: bytes, rounds: int = 8) -> bytes:
        self._log(f"--- 🔒 Feistel Encrypt (Phase 2) ---")
        padded_data = self.pad_data(data)
        result = bytearray()
        
        for block_start in range(0, len(padded_data), 8):
            block = padded_data[block_start:block_start + 8]
            L, R = block[:4], block[4:8]
            
            for round_num in range(rounds):
                f_result = self.f_function(R, round_num) 
                new_L = self.xor_blocks(L, f_result)
                L, R = R, new_L # Swap
            
            result.extend(L)
            result.extend(R)
        return bytes(result)
    
    def enhanced_feistel_decrypt(self, data: bytes, rounds: int = 8) -> bytes:
        self._log(f"--- 🔓 Feistel Decrypt (Phase 2) ---")
        result = bytearray()
        
        for block_start in range(0, len(data), 8):
            block = data[block_start:block_start + 8]
            L, R = block[:4], block[4:8]
            
            for round_num in range(rounds-1, -1, -1):
                old_R = L
                f_result = self.f_function(L, round_num)
                old_L = self.xor_blocks(R, f_result)
                L, R = old_L, old_R 
            
            result.extend(L)
            result.extend(R)
        return bytes(result)
    
    def stream_cipher_layer(self, data: bytes) -> bytes:
        self._log(f"--- 💧 Stream Cipher (Phase 3) ---")
        i = j = 0
        S = self.rc4_state.copy() 
        result = bytearray()
        
        for byte in data:
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            t = (S[i] + S[j]) % 256
            result.append(byte ^ S[t])
        
        return bytes(result)
    
    def encrypt(self, plaintext: str) -> str:
        try:
            # LAYER 1: XOR
            xor_layer_output = xor_encrypt(plaintext, self.key_str, "INTERNAL_LAYER_SALT")
            if not xor_layer_output: return ""

            data = xor_layer_output.encode('utf-8')
            
            # LAYER 2: Feistel + RC4
            feistel = self.enhanced_feistel_encrypt(data)
            stream = self.stream_cipher_layer(feistel)
            
            return base64.b64encode(stream).decode('utf-8')
        except Exception as e:
            print(f"Encrypt Error: {e}")
            return ""
    
    def decrypt(self, ciphertext_b64: str) -> str:
        try:
            # LAYER 2: Feistel + RC4 Decryption
            data = base64.b64decode(ciphertext_b64)
            stream = self.stream_cipher_layer(data)
            feistel = self.enhanced_feistel_decrypt(stream)
            
            xor_layer_input = self.unpad_data(feistel).decode('utf-8')
            
            # LAYER 1: XOR Decryption
            original_text = xor_decrypt(xor_layer_input, self.key_str, "INTERNAL_LAYER_SALT")
            
            return original_text
        except Exception as e:
            print(f"Decrypt Error: {e}")
            return "[Decryption Error]"

if __name__ == "__main__":
    print("--- Testing Fix ---")
    key = "TestKey123"
    msg = "Hello World"
    cipher = AdaptiveFeistelRC4(key, verbose=True) # تفعيل الـ verbose للتأكد من أن الـ log يعمل
    
    enc = cipher.encrypt(msg)
    print(f"Encrypted: {enc}")
    
    dec = cipher.decrypt(enc)
    print(f"Decrypted: {dec}")