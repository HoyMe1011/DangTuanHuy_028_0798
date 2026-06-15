import os
import rsa

class RSACipher:
    def __init__(self):
        # We determine the key directory relative to this file
        current_dir = os.path.dirname(os.path.abspath(__file__))
        self.key_dir = os.path.join(current_dir, "key")
        self.private_key_path = os.path.join(self.key_dir, "private_key.pem")
        self.public_key_path = os.path.join(self.key_dir, "public_key.pem")
        
        # Ensure the key directory exists
        os.makedirs(self.key_dir, exist_ok=True)

    def generate_keys(self):
        """Generates 1024-bit RSA keys and saves them to key/ directory in PKCS#1 format."""
        (pubkey, privkey) = rsa.newkeys(1024)
        
        with open(self.public_key_path, 'wb') as f:
            f.write(pubkey.save_pkcs1())
            
        with open(self.private_key_path, 'wb') as f:
            f.write(privkey.save_pkcs1())

    def load_keys(self):
        """Loads and returns (private_key, public_key) from the pem files.
        If files do not exist, it generates them first.
        """
        if not os.path.exists(self.private_key_path) or not os.path.exists(self.public_key_path):
            self.generate_keys()
            
        with open(self.private_key_path, 'rb') as f:
            privkey = rsa.PrivateKey.load_pkcs1(f.read())
            
        with open(self.public_key_path, 'rb') as f:
            pubkey = rsa.PublicKey.load_pkcs1(f.read())
            
        return privkey, pubkey

    def encrypt(self, message: str, key) -> bytes:
        """Encrypts the message using the provided public key (or public components of a private key)."""
        if isinstance(key, rsa.PublicKey):
            return rsa.encrypt(message.encode('utf-8'), key)
        elif isinstance(key, rsa.PrivateKey):
            # Fallback to constructing a PublicKey from the private key's n and e
            pubkey = rsa.PublicKey(key.n, key.e)
            return rsa.encrypt(message.encode('utf-8'), pubkey)
        else:
            raise ValueError("Invalid key type for encryption")

    def decrypt(self, ciphertext: bytes, key) -> str:
        """Decrypts the ciphertext using the provided private key."""
        if isinstance(key, rsa.PrivateKey):
            return rsa.decrypt(ciphertext, key).decode('utf-8')
        elif isinstance(key, rsa.PublicKey):
            raise ValueError("Decryption requires a PrivateKey")
        else:
            raise ValueError("Invalid key type for decryption")

    def sign(self, message: str, private_key: rsa.PrivateKey) -> bytes:
        """Signs the message using SHA-256 and the private key."""
        if not isinstance(private_key, rsa.PrivateKey):
            raise ValueError("Signing requires a PrivateKey")
        return rsa.sign(message.encode('utf-8'), private_key, 'SHA-256')

    def verify(self, message: str, signature: bytes, public_key: rsa.PublicKey) -> bool:
        """Verifies the SHA-256 signature of the message using the public key."""
        if not isinstance(public_key, rsa.PublicKey):
            raise ValueError("Verification requires a PublicKey")
        try:
            rsa.verify(message.encode('utf-8'), signature, public_key)
            return True
        except rsa.VerificationError:
            return False