from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
import base64

def generate_key_pair():
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    # Get public key
    public_key = private_key.public_key()
    return private_key, public_key

def encrypt_string(public_key, message):
    # Convert string to bytes and encrypt
    message_bytes = message.encode('utf-8')
    ciphertext = public_key.encrypt(
        message_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    # Convert to base64 for easy handling
    return base64.b64encode(ciphertext).decode('utf-8')

def decrypt_string(private_key, encrypted_message):
    # Convert from base64 and decrypt
    encrypted_bytes = base64.b64decode(encrypted_message.encode('utf-8'))
    plaintext = private_key.decrypt(
        encrypted_bytes,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return plaintext.decode('utf-8')

# Example usage
if __name__ == "__main__":
    # Generate key pair
    private_key, public_key = generate_key_pair()
    
    # Original message
    message = "hello"
    print(f"Original message: {message}")
    print()
    # Encrypt
    encrypted = encrypt_string(public_key, message)
    print(f"Encrypted message: {encrypted}")
    print()
    # Export and print private key in PEM format
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    print(f"Private key:\n{pem_private.decode('utf-8')}")
    print()
    # Decrypt
    decrypted = decrypt_string(private_key, encrypted)
    print(f"Decrypted message: {decrypted}")