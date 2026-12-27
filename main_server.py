# main_server.py
import asyncio
import websockets
import json
import config
from encryption import AdaptiveFeistelRC4
from xor_crypto import xor_decrypt  # <--- الاستيراد الجديد

connected_clients = set()
client_sessions = {}

async def handle_client(websocket):
    print(f"[+] Client Connected")
    connected_clients.add(websocket)
    
    master_key = config.MASTER_KEY
    master_salt = config.SALT

    try:
        async for message in websocket:
            try:
                data = json.loads(message)
            except: continue

            msg_type = data.get('type')

            # --- Handshake Phase ---
            if msg_type == 'handshake':
                encrypted_session_key = data.get('payload')
                
                # استخدام الدالة المستوردة
                session_key = xor_decrypt(encrypted_session_key, master_key, master_salt)
                
                if session_key:
                    print(f"🔑 [KEY CHECK] Client Session Key: {session_key}")
                    
                    crypto_instance =  AdaptiveFeistelRC4(session_key)
                    client_sessions[websocket] = {
                        'crypto': crypto_instance,
                        'authed': True
                    }
                    await websocket.send(json.dumps({'type': 'handshake_ack'}))
                else:
                    print("❌ Handshake Failed: Invalid XOR Key")

            # --- Message Phase ---
            elif msg_type == 'message':
                if websocket not in client_sessions: continue

                sender = data.get('sender', 'Anonymous')
                is_encrypted = data.get('encrypted', True)
                incoming_text = data.get('text')
                
                plain_text = incoming_text
                if is_encrypted:
                    sender_crypto = client_sessions[websocket]['crypto']
                    try:
                        decrypted = sender_crypto.decrypt(incoming_text)
                        if "[Decryption" not in decrypted:
                            plain_text = decrypted
                        else:
                            plain_text = "[CORRUPTED]"
                    except:
                        plain_text = "[ERROR]"
                
                print(f"💬 [{sender}]: {plain_text}")

                for client in connected_clients:
                    if client in client_sessions:
                        target_crypto = client_sessions[client]['crypto']
                        outgoing_text = plain_text
                        if is_encrypted:
                            outgoing_text = target_crypto.encrypt(plain_text)
                        
                        await client.send(json.dumps({
                            'type': 'message',
                            'sender': sender,
                            'text': outgoing_text,
                            'encrypted': is_encrypted,
                            'ts': data.get('ts')
                        }))

            # --- Visualization Phase ---
            elif msg_type == 'visualize':
                for client in connected_clients:
                    await client.send(json.dumps({
                        'type': 'visual_update',
                        'sender': data.get('sender'),
                        'plain': data.get('plain'),
                        'cipher': data.get('cipher'),
                        'sKey': data.get('sKey'),
                        'encrypted': is_encrypted,
                        'ts': data.get('ts')
                    }))

    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        connected_clients.remove(websocket)
        if websocket in client_sessions:
            del client_sessions[websocket]

async def main():
    print(f"Unified Secure Server Running on 8765...")
    async with websockets.serve(handle_client, "0.0.0.0", 8765):
        await asyncio.Future()

if __name__ == "__main__":
    asyncio.run(main())