class CryptoEngine {
    constructor(key) {
        this.encoder = new TextEncoder();
        this.decoder = new TextDecoder();
        this.master_key_string = key; 
        this.master_key = this.encoder.encode(key);
        // هذا الملح يجب أن يطابق الموجود في البايثون تماماً
        this.internal_salt = "INTERNAL_LAYER_SALT"; 
        
        this.s_box = Array.from({ length: 256 }, (_, i) => i);
        this.dynamic_sbox = [];
        this.rc4_state = [];
        this.init();
    }

    init() {
        let j = 0;
        let S = [...this.s_box];
        for (let i = 0; i < 256; i++) {
            j = (j + S[i] + this.master_key[i % this.master_key.length]) % 256;
            [S[i], S[j]] = [S[j], S[i]];
        }
        this.rc4_state = [...S];
        for (let i = 0; i < 64; i++) {
            let val = (S[(i * 4) % 256] ^ S[(i * 4 + 1) % 256] ^
                S[(i * 4 + 2) % 256] ^ S[(i * 4 + 3) % 256]) & 0x0F;
            this.dynamic_sbox.push(val);
        }
    }

    // --- Core Feistel Functions ---
    gf_mul(a, b) {
        let p = 0;
        for (let i = 0; i < 8; i++) {
            if ((b & 1) !== 0) p ^= a;
            let carry = (a & 0x80) !== 0;
            a = (a << 1) & 0xFF;
            if (carry) a ^= 0x1B;
            b >>= 1;
        }
        return p & 0xFF;
    }

    mix_cols(data) {
        let res = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i += 2) {
            if (i + 1 < data.length) {
                let a = data[i], b = data[i + 1];
                res[i] = this.gf_mul(a, 2) ^ this.gf_mul(b, 3);
                res[i + 1] = this.gf_mul(a, 1) ^ this.gf_mul(b, 2);
            } else { res[i] = data[i]; }
        }
        return res;
    }

    permute(data) {
        let res = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i++) {
            res[i] = ((data[i] << 2) | (data[i] >> 6)) & 0xFF;
        }
        return res;
    }

    f_func(data, rnd) {
        let sub = new Uint8Array(data.length);
        for (let i = 0; i < data.length; i++) {
            let h6 = data[i] >> 2;
            let l2 = data[i] & 0x03;
            sub[i] = (this.dynamic_sbox[h6 % 64] << 2) | l2;
        }
        return this.permute(this.mix_cols(sub));
    }

    xor_blk(a, b) {
        let res = new Uint8Array(a.length);
        for (let i = 0; i < a.length; i++) res[i] = a[i] ^ b[i];
        return res;
    }

    pad(data) {
        let pad = 8 - (data.length % 8);
        let res = new Uint8Array(data.length + pad);
        res.set(data);
        res.fill(pad, data.length);
        return res;
    }

    unpad(data) {
        if (data.length === 0) return data;
        let pad = data[data.length - 1];
        if (pad > 8 || pad === 0) return data;
        return data.slice(0, data.length - pad);
    }

    stream(data) {
        let S = [...this.rc4_state];
        let i = 0, j = 0;
        let res = new Uint8Array(data.length);
        for (let k = 0; k < data.length; k++) {
            i = (i + 1) % 256;
            j = (j + S[i]) % 256;
            [S[i], S[j]] = [S[j], S[i]];
            let K = S[(S[i] + S[j]) % 256];
            res[k] = data[k] ^ K;
        }
        return res;
    }

    // --- Helper: Layer 1 XOR Functions (Added) ---
    // تشفير الطبقة الأولى: نص -> XOR -> Base64
    internal_xor_encrypt(text) {
        let key = this.master_key_string;
        let salt = this.internal_salt;
        let res = text; // نبدأ بالنص الأصلي
        
        // 3 جولات كما في البايثون
        for (let r = 0; r < 3; r++) {
            let tmp = "";
            for (let i = 0; i < res.length; i++) {
                let k = key.charCodeAt(i % key.length) ^ salt.charCodeAt(i % salt.length) ^ r;
                tmp += String.fromCharCode(res.charCodeAt(i) ^ k);
            }
            res = tmp;
        }
        return btoa(res); // إرجاع Base64
    }

    // فك تشفير الطبقة الأولى: Base64 -> XOR -> نص
    internal_xor_decrypt(b64text) {
        try {
            let text = atob(b64text); // فك الـ Base64 أولاً
            let key = this.master_key_string;
            let salt = this.internal_salt;
            let res = text;

            // 3 جولات (بنفس ترتيب التشفير لأن XOR عكسي بحد ذاته)
            for (let r = 0; r < 3; r++) {
                let tmp = "";
                for (let i = 0; i < res.length; i++) {
                    let k = key.charCodeAt(i % key.length) ^ salt.charCodeAt(i % salt.length) ^ r;
                    tmp += String.fromCharCode(res.charCodeAt(i) ^ k);
                }
                res = tmp;
            }
            return res;
        } catch (e) {
            console.error("Layer 1 Decrypt Failed:", e);
            return "";
        }
    }

    // --- Main Public Methods ---
    
    encrypt(text) {
        try {
            // LAYER 1: XOR Encryption
            // النتيجة هنا هي string بصيغة Base64
            let layer1_output = this.internal_xor_encrypt(text);
            
            // LAYER 2: Feistel + RC4 Encryption
            // نحول ناتج الطبقة الأولى إلى bytes ليدخل في Feistel
            let data = this.encoder.encode(layer1_output);
            let padded = this.pad(data);
            
            let res = new Uint8Array(padded.length);
            for (let s = 0; s < padded.length; s += 8) {
                let block = padded.slice(s, s + 8);
                let L = block.slice(0, 4), R = block.slice(4, 8);
                for (let r = 0; r < 8; r++) {
                    let f = this.f_func(R, r);
                    let nL = this.xor_blk(L, f);
                    L = R; R = nL;
                }
                res.set(L, s); res.set(R, s + 4);
            }
            let final = this.stream(res);
            
            // الناتج النهائي Base64 لطبقة Feistel
            return btoa(String.fromCharCode(...final));
        } catch (e) { console.error(e); return ""; }
    }

    decrypt(b64) {
        try {
            // LAYER 2: Feistel + RC4 Decryption (Reverse)
            let bin = atob(b64);
            let data = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);

            let feistel = this.stream(data);
            let res = new Uint8Array(feistel.length);
            for (let s = 0; s < feistel.length; s += 8) {
                let block = feistel.slice(s, s + 8);
                let L = block.slice(0, 4), R = block.slice(4, 8);
                for (let r = 7; r >= 0; r--) {
                    let oldR = L;
                    let f = this.f_func(L, r);
                    let oldL = this.xor_blk(R, f);
                    L = oldL; R = oldR;
                }
                res.set(L, s); res.set(R, s + 4);
            }
            
            // الناتج هنا هو نص (Base64) الذي خرج من Layer 1
            let layer2_output_str = this.decoder.decode(this.unpad(res));

            // LAYER 1: XOR Decryption
            // نفك تشفير الطبقة الأولى لنحصل على النص الأصلي
            return this.internal_xor_decrypt(layer2_output_str);

        } catch (e) { return "[DECRYPTION FAILED]"; }
    }
}

// Global helper for handshake (Keep as is)
function xorEncrypt(text, key, salt) {
    let res = "";
    for (let r = 0; r < 3; r++) {
        let tmp = "";
        for (let i = 0; i < text.length; i++) {
            let k = key.charCodeAt(i % key.length) ^ salt.charCodeAt(i % salt.length) ^ r;
            tmp += String.fromCharCode(text.charCodeAt(i) ^ k);
        }
        text = tmp;
    }
    return btoa(text);
}

// --- WebSocket & UI Logic ---

const socket = new WebSocket('ws://' + window.location.hostname + ':8765'); 
let engine = null;
let username = "User_" + Math.floor(Math.random() * 1000);
const toggle = document.getElementById('enc-toggle');

if (toggle) {
    toggle.addEventListener('change', (e) => {
        const lbl = document.getElementById('enc-status');
        if (lbl) {
            lbl.innerText = e.target.checked ? "ENCRYPTED" : "PLAINTEXT";
            lbl.style.color = e.target.checked ? "#0f0" : "#f00";
        }
    });
}

async function init() {
    try {
        const res = await fetch('/api/get_public_config');
        const cfg = await res.json();

        let sKey = Math.random().toString(36).substring(2) + Date.now().toString(36);
        console.log("%c🔑 [KEY CHECK] My Session Key: " + sKey, "color: yellow; background: #333; font-size: 14px; padding: 4px;");

        // Handshake uses simple XOR only (Layer 1 logic)
        let payload = xorEncrypt(sKey, cfg.master_key, cfg.salt);

        socket.send(JSON.stringify({ type: 'handshake', payload: payload }));
        engine = new CryptoEngine(sKey);
    } catch (e) { console.error(e); }
}

socket.onopen = init;

socket.onmessage = (e) => {
    const d = JSON.parse(e.data);
    if (d.type === 'handshake_ack') {
        let overlay = document.getElementById('overlay');
        if (overlay) overlay.style.display = 'none';
        
        let msgInput = document.getElementById('msg-input');
        if (msgInput) msgInput.disabled = false;
        
        let sendBtn = document.getElementById('send-btn');
        if (sendBtn) sendBtn.disabled = false;
    }
    if (d.type === 'message') {
        if (d.sender === username) return;
        let flag = toggle ? toggle.checked : false;

        let txt = d.text;
        let secure = d.encrypted;
        if (secure && engine && flag ) {
            // The decrypt method now handles both layers automatically
            txt = engine.decrypt(d.text);
        }
        append(d.sender, txt, false, secure);
    }
}

function send() {
    let inp = document.getElementById('msg-input');
    let txt = inp.value;
    if (!txt) return;

    let secure = toggle ? toggle.checked : false;
    let payload = txt;

    // Encrypt handles both layers automatically
    if (secure && engine) payload = engine.encrypt(txt);

    append("YOU", txt, true, secure);

    // 1. Send normal message to chat
    socket.send(JSON.stringify({
        type: 'message', sender: username, text: payload, encrypted: secure, ts: Date.now()
    }));

    // 2. Send monitoring data to dashboard
    socket.send(JSON.stringify({
        type: 'visualize',
        sender: username,
        plain: txt,
        cipher: payload,
        sKey: (engine ? engine.master_key_string : null),
        ts: Date.now()
    }));

    inp.value = '';
}

const sendBtn = document.getElementById('send-btn');
if (sendBtn) sendBtn.onclick = send;

const msgInput = document.getElementById('msg-input');
if (msgInput) msgInput.onkeypress = (e) => { if (e.key === 'Enter') send() };

function append(user, txt, isMe, isSec) {
    let box = document.getElementById('chat-box');
    if (!box) return;
    
    let div = document.createElement('div');
    div.className = `msg ${isMe ? 'sent' : 'received'} ${isSec ? '' : 'unsecure'}`;
    div.innerHTML = `<div class="meta">${user} ${isSec ? '🔒' : '⚠️'}</div><div>${txt}</div>`;
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
}