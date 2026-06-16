import hashlib
from typing import List, Optional, Tuple


class MerkleTree:

    def __init__(self, piece_hashes: List[bytes]):
        self.piece_hashes = piece_hashes
        self.num_pieces = len(piece_hashes)
        self.tree = self._build_tree()
        self.root_hash = self.tree[1] if self.tree else b''

    @classmethod
    def from_data(cls, data: bytes, piece_size: int = 256 * 1024) -> 'MerkleTree':
        pieces = []
        for i in range(0, len(data), piece_size):
            piece = data[i:i + piece_size]
            pieces.append(hashlib.sha256(piece).digest())
        if not pieces:
            pieces = [hashlib.sha256(b'').digest()]
        return cls(pieces)

    def _build_tree(self) -> List[bytes]:
        if not self.piece_hashes:
            return [b'']
        n = self.num_pieces
        next_pow2 = 1
        while next_pow2 < n:
            next_pow2 *= 2
        leaves = list(self.piece_hashes) + [b'\x00' * 32] * (next_pow2 - n)
        tree = [b''] * (2 * next_pow2)
        for i in range(next_pow2):
            tree[next_pow2 + i] = leaves[i]
        for i in range(next_pow2 - 1, 0, -1):
            tree[i] = hashlib.sha256(tree[2 * i] + tree[2 * i + 1]).digest()
        return tree

    def get_proof(self, piece_index: int) -> List[Tuple[bytes, bool]]:
        if piece_index < 0 or piece_index >= self.num_pieces:
            raise IndexError(f"Piece index {piece_index} out of range")
        n = len(self.tree) // 2
        idx = n + piece_index
        proof = []
        while idx > 1:
            sibling = idx ^ 1
            is_right = (idx % 2 == 0)
            proof.append((self.tree[sibling], is_right))
            idx //= 2
        return proof

    @staticmethod
    def verify_piece(piece_data: bytes, piece_index: int, root_hash: bytes,
                     proof: List[Tuple[bytes, bool]]) -> bool:
        current = hashlib.sha256(piece_data).digest()
        for sibling_hash, is_right in proof:
            if is_right:
                current = hashlib.sha256(current + sibling_hash).digest()
            else:
                current = hashlib.sha256(sibling_hash + current).digest()
        return current == root_hash

    def verify_all_pieces(self, data: bytes, piece_size: int = 256 * 1024) -> bool:
        for i in range(self.num_pieces):
            start = i * piece_size
            piece = data[start:start + piece_size]
            piece_hash = hashlib.sha256(piece).digest()
            if piece_hash != self.piece_hashes[i]:
                return False
        return True

    def get_piece_hash(self, index: int) -> bytes:
        return self.piece_hashes[index]

    def serialize(self) -> dict:
        return {
            'root_hash': self.root_hash,
            'piece_hashes': self.piece_hashes,
            'num_pieces': self.num_pieces,
        }

    @classmethod
    def deserialize(cls, data: dict) -> 'MerkleTree':
        return cls(data['piece_hashes'])
