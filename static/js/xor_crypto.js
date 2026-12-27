// static/js/xor_crypto.js

function xorEncrypt(text, key, salt) {
    let data = text;
    for (let round = 0; round < 3; round++) {
        let result = "";
        for (let i = 0; i < data.length; i++) {
            let k = key.charCodeAt(i % key.length) ^ salt.charCodeAt(i % salt.length) ^ round;
            result += String.fromCharCode(data.charCodeAt(i) ^ k);
        }
        data = result;
    }
    return btoa(data);
}

function xorDecrypt(b64Text, key, salt) {
    try {
        let data = atob(b64Text); // فك الـ Base64 أولاً
        // التكرار العكسي لفك التشفير (مثل السيرفر)
        for (let round = 2; round >= 0; round--) {
            let result = "";
            for (let i = 0; i < data.length; i++) {
                let k = key.charCodeAt(i % key.length) ^ salt.charCodeAt(i % salt.length) ^ round;
                result += String.fromCharCode(data.charCodeAt(i) ^ k);
            }
            data = result;
        }
        return data;
    } catch (e) {
        console.error("XOR Decrypt Error:", e);
        return "";
    }
}