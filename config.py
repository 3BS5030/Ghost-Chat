# config.py
import json
import os

CONFIG_FILE = 'crypto_config.json'
# config.py

MASTER_KEY = "SystemMasterKey_2025" 
SALT = "StaticSystemSalt_X99"

DEFAULT_CONFIG = {
    "MASTER_KEY": "MasterSecret123", 
    "salt": "RandomSalt_99"
}

def load_config():
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_CONFIG)
        return DEFAULT_CONFIG
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except:
        return DEFAULT_CONFIG

def save_config(config):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config, f, indent=4)