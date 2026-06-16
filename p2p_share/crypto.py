import hashlib
import os
import struct
import asyncio
from typing import Optional, Tuple
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


MAGIC = b'P2PS'
PROTOCOL_VERSION = 1


class EncryptedTransport:

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        self._private_key = X25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._send_cipher: Optional[ChaCha20Poly1305] = None
        self._recv_cipher: Optional[ChaCha20Poly1305] = None
        self._send_nonce = 0
        self._recv_nonce = 0
        self._buffer = b''

    async def do_handshake(self, is_initiator: bool) -> bytes:
        my_pub_bytes = self._public_key.public_bytes_raw()
        await self._send_raw(MAGIC + struct.pack('!B', PROTOCOL_VERSION) + my_pub_bytes)
        data = await self._recv_exact(4 + 1 + 32)
        if data[:4] != MAGIC:
            raise ValueError(f"Invalid magic: {data[:4]}")
        version = data[4]
        if version != PROTOCOL_VERSION:
            raise ValueError(f"Protocol version mismatch: {version}")
        peer_pub_bytes = data[5:37]
        peer_pub_key = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared_secret = self._private_key.exchange(peer_pub_key)
        key_a = hashlib.sha256(shared_secret + b'\x00').digest()
        key_b = hashlib.sha256(shared_secret + b'\x01').digest()
        if is_initiator:
            send_key, recv_key = key_a, key_b
        else:
            send_key, recv_key = key_b, key_a
        self._send_cipher = ChaCha20Poly1305(send_key)
        self._recv_cipher = ChaCha20Poly1305(recv_key)
        return peer_pub_bytes

    async def send_encrypted(self, plaintext: bytes) -> None:
        if self._send_cipher is None:
            raise RuntimeError("Handshake not completed")
        nonce = self._make_nonce(self._send_nonce)
        self._send_nonce += 1
        ciphertext = self._send_cipher.encrypt(nonce, plaintext, None)
        length = len(ciphertext)
        self.writer.write(struct.pack('!I', length) + ciphertext)
        await self.writer.drain()

    async def recv_encrypted(self) -> bytes:
        if self._recv_cipher is None:
            raise RuntimeError("Handshake not completed")
        length_data = await self._recv_exact(4)
        length = struct.unpack('!I', length_data)[0]
        ciphertext = await self._recv_exact(length)
        nonce = self._make_nonce(self._recv_nonce)
        self._recv_nonce += 1
        plaintext = self._recv_cipher.decrypt(nonce, ciphertext, None)
        return plaintext

    @staticmethod
    def _make_nonce(counter: int) -> bytes:
        return counter.to_bytes(12, 'big')

    async def _send_raw(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def _recv_exact(self, n: int) -> bytes:
        data = b''
        while len(data) < n:
            chunk = await self.reader.read(n - len(data))
            if not chunk:
                raise ConnectionError("Connection closed")
            data += chunk
        return data

    def close(self):
        try:
            self.writer.close()
        except Exception:
            pass
