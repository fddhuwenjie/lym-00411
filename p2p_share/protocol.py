import struct
from enum import IntEnum
from typing import Optional, Tuple, List


class MessageType(IntEnum):
    CHOKE = 0
    UNCHOKE = 1
    INTERESTED = 2
    NOT_INTERESTED = 3
    HAVE = 4
    BITFIELD = 5
    REQUEST = 6
    PIECE = 7
    CANCEL = 8
    PORT = 9


class MessageProtocol:

    @staticmethod
    def encode_handshake(info_hash: bytes, peer_id: bytes, reserved: bytes = b'\x00' * 8) -> bytes:
        pstr = b'P2PShare1.0'
        return struct.pack('!B', len(pstr)) + pstr + reserved + info_hash + peer_id

    @staticmethod
    def decode_handshake(data: bytes) -> Tuple[bytes, bytes, bytes]:
        pstrlen = data[0]
        offset = 1 + pstrlen
        reserved = data[offset:offset + 8]
        info_hash = data[offset + 8:offset + 8 + 32]
        peer_id = data[offset + 8 + 32:offset + 8 + 32 + 20]
        return info_hash, peer_id, reserved

    @staticmethod
    def encode_message(msg_type: MessageType, payload: bytes = b'') -> bytes:
        length = 1 + len(payload)
        return struct.pack('!I', length) + struct.pack('!B', msg_type) + payload

    @staticmethod
    def decode_message(data: bytes) -> Tuple[MessageType, bytes]:
        if len(data) == 0:
            return MessageType(0), b''
        msg_type = MessageType(data[0])
        payload = data[1:]
        return msg_type, payload

    @staticmethod
    def encode_have(piece_index: int) -> bytes:
        return MessageProtocol.encode_message(MessageType.HAVE, struct.pack('!I', piece_index))

    @staticmethod
    def decode_have(payload: bytes) -> int:
        return struct.unpack('!I', payload)[0]

    @staticmethod
    def encode_bitfield(bitfield: bytes) -> bytes:
        return MessageProtocol.encode_message(MessageType.BITFIELD, bitfield)

    @staticmethod
    def decode_bitfield(payload: bytes) -> bytes:
        return payload

    @staticmethod
    def encode_request(index: int, begin: int, length: int) -> bytes:
        return MessageProtocol.encode_message(
            MessageType.REQUEST,
            struct.pack('!III', index, begin, length)
        )

    @staticmethod
    def decode_request(payload: bytes) -> Tuple[int, int, int]:
        return struct.unpack('!III', payload)

    @staticmethod
    def encode_piece(index: int, begin: int, block: bytes) -> bytes:
        return MessageProtocol.encode_message(
            MessageType.PIECE,
            struct.pack('!II', index, begin) + block
        )

    @staticmethod
    def decode_piece(payload: bytes) -> Tuple[int, int, bytes]:
        index = struct.unpack('!I', payload[:4])[0]
        begin = struct.unpack('!I', payload[4:8])[0]
        block = payload[8:]
        return index, begin, block

    @staticmethod
    def encode_cancel(index: int, begin: int, length: int) -> bytes:
        return MessageProtocol.encode_message(
            MessageType.CANCEL,
            struct.pack('!III', index, begin, length)
        )

    @staticmethod
    def decode_cancel(payload: bytes) -> Tuple[int, int, int]:
        return struct.unpack('!III', payload)

    @staticmethod
    def bitfield_from_pieces(have_pieces: set, num_pieces: int) -> bytes:
        num_bytes = (num_pieces + 7) // 8
        bitfield = bytearray(num_bytes)
        for i in have_pieces:
            byte_idx = i // 8
            bit_idx = 7 - (i % 8)
            bitfield[byte_idx] |= (1 << bit_idx)
        return bytes(bitfield)

    @staticmethod
    def pieces_from_bitfield(bitfield: bytes) -> set:
        pieces = set()
        for byte_idx, byte_val in enumerate(bitfield):
            for bit_idx in range(8):
                if byte_val & (1 << (7 - bit_idx)):
                    pieces.add(byte_idx * 8 + bit_idx)
        return pieces
