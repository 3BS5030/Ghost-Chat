# xor_crypto.py
import base64

def xor_decrypt(encrypted_str, key, salt):
    """
    فك تشفير XOR المستخدم في المصافحة (Server Side)
    """
    if not key or not salt: return None
    try:
        # 1. Decode Base64
        data = base64.b64decode(encrypted_str).decode('latin-1')
        
        # 2. XOR Operations (3 Rounds)
        for round_num in range(2, -1, -1):
            result = ""
            for i in range(len(data)):
                k = ord(key[i % len(key)]) ^ ord(salt[i % len(salt)]) ^ round_num
                result += chr(ord(data[i]) ^ k)
            data = result
        return data
    except Exception as e:
        print(f"XOR Decryption Error: {e}")
        return None

def xor_encrypt(text, key, salt):
    """
    تشفير XOR (لو احتجته في السيرفر مستقبلاً)
    """
    if not key or not salt: return None
    try:
        data = text
        for round_num in range(3):
            result = ""
            for i in range(len(data)):
                k = ord(key[i % len(key)]) ^ ord(salt[i % len(salt)]) ^ round_num
                result += chr(ord(data[i]) ^ k)
            data = result
        return base64.b64encode(data.encode('latin-1')).decode('utf-8')
    except:
        return None