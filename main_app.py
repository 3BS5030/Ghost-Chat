# main_app.py
import sys
import os
from flask import Flask, render_template, jsonify
import config  # استيراد ملف الثوابت النظيف

app = Flask(__name__, template_folder='templates')
app.secret_key = 'unified_chat_session_key'

@app.route('/')
def home():
    return render_template('unified_chat.html')

@app.route('/api/get_public_config', methods=['GET'])
def get_public_config():
    # إرسال المفاتيح للعميل لبدء المصافحة
    return jsonify({
        "master_key": config.MASTER_KEY,
        "salt": config.SALT
    })

@app.route('/dashboard')
def dashboard():
    """صفحة مراقبة رحلة البيانات"""
    return render_template('dashboard.html')


if __name__ == '__main__':
    print("Running Unified Web App...")
    app.run(host='0.0.0.0', port=8000, debug=True)