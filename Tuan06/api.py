from flask import Flask, request, jsonify
from cipher.rsa import RSACipher

app = Flask(__name__)

#RSA CIPHER ALGORITHM
rsa_cipher = RSACipher()

@app.route('/api/rsa/generate_keys', methods=['GET'])
def rsa_generate_keys():
    rsa_cipher.generate_keys()
    return jsonify({'message': 'Keys generated successfully'})

@app.route("/api/rsa/encrypt", methods=["POST"])
def rsa_encrypt():
    try:
        data = request.json
        if not data or 'message' not in data or 'key_type' not in data:
            return jsonify({'error': 'Missing message or key_type in request'}), 400
        message = data['message']
        key_type = data['key_type']
        private_key, public_key = rsa_cipher.load_keys()
        if key_type == 'public':
            key = public_key
        elif key_type == 'private':
            key = private_key
        else:
            return jsonify({'error': 'Invalid key type'}), 400
        encrypted_message = rsa_cipher.encrypt(message, key)
        encrypted_hex = encrypted_message.hex()
        return jsonify({'encrypted_message': encrypted_hex})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route("/api/rsa/decrypt", methods=["POST"])
def rsa_decrypt():
    try:
        data = request.json
        if not data or 'ciphertext' not in data or 'key_type' not in data:
            return jsonify({'error': 'Missing ciphertext or key_type in request'}), 400
        ciphertext_hex = data['ciphertext']
        key_type = data['key_type']
        private_key, public_key = rsa_cipher.load_keys()
        if key_type == 'public':
            key = public_key
        elif key_type == 'private':
            key = private_key
        else:
            return jsonify({'error': 'Invalid key type'}), 400
        try:
            ciphertext = bytes.fromhex(ciphertext_hex)
        except ValueError:
            return jsonify({'error': 'Ciphertext must be a valid hexadecimal string'}), 400
        decrypted_message = rsa_cipher.decrypt(ciphertext, key)
        return jsonify({'decrypted_message': decrypted_message})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/rsa/sign', methods=['POST'])
def rsa_sign_message():
    try:
        data = request.json
        if not data or 'message' not in data:
            return jsonify({'error': 'Missing message in request'}), 400
        message = data['message']
        private_key, _ = rsa_cipher.load_keys()
        signature = rsa_cipher.sign(message, private_key)
        signature_hex = signature.hex()
        return jsonify({'signature': signature_hex})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/rsa/verify', methods=['POST'])
def rsa_verify_signature():
    try:
        data = request.json
        if not data or 'message' not in data or 'signature' not in data:
            return jsonify({'error': 'Missing message or signature in request'}), 400
        message = data['message']
        signature_hex = data['signature']
        _, public_key = rsa_cipher.load_keys()
        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError:
            return jsonify({'error': 'Signature must be a valid hexadecimal string'}), 400
        is_verified = rsa_cipher.verify(message, signature, public_key)
        return jsonify({'is_verified': is_verified})
    except Exception as e:
        return jsonify({'error': str(e)}), 400

#main function
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)