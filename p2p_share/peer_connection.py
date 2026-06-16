import asyncio
import struct
from typing import Optional, Callable, Tuple
from p2p_share.crypto import EncryptedTransport
from p2p_share.protocol import MessageProtocol, MessageType


class PeerConnection:
    MAX_PEER_ID = 20

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 info_hash: bytes, peer_id: bytes, is_initiator: bool = True):
        self.reader = reader
        self.writer = writer
        self.info_hash = info_hash
        self.peer_id = peer_id
        self.is_initiator = is_initiator
        self.transport = EncryptedTransport(reader, writer)
        self.remote_peer_id: Optional[bytes] = None
        self.remote_bitfield: set = set()
        self.choked = True
        self.interested = False
        self.peer_choked = True
        self.peer_interested = False
        self._running = False
        self._message_handler: Optional[Callable] = None
        self._handshake_done = False

    async def do_handshake(self) -> bytes:
        hs_msg = MessageProtocol.encode_handshake(self.info_hash, self.peer_id)
        await self.transport._send_raw(hs_msg)

        pstrlen_byte = b''
        while len(pstrlen_byte) < 1:
            chunk = await self.reader.read(1)
            if not chunk:
                raise ConnectionError("Connection closed during handshake")
            pstrlen_byte += chunk
        pstrlen = pstrlen_byte[0]

        hs_size = 1 + pstrlen + 8 + 32 + 20
        remaining = hs_size - 1
        rest = b''
        while len(rest) < remaining:
            chunk = await self.reader.read(remaining - len(rest))
            if not chunk:
                raise ConnectionError("Connection closed during handshake")
            rest += chunk

        full_response = pstrlen_byte + rest
        info_hash_recv, peer_id_recv, reserved = MessageProtocol.decode_handshake(full_response)
        if info_hash_recv != self.info_hash:
            raise ValueError("Info hash mismatch")
        self.remote_peer_id = peer_id_recv

        self.transport.reader = self.reader
        self.transport.writer = self.writer
        await self.transport.do_handshake(self.is_initiator)
        self._handshake_done = True
        return peer_id_recv

    async def wait_for_handshake(self) -> bytes:
        pstrlen_byte = b''
        while len(pstrlen_byte) < 1:
            chunk = await self.reader.read(1)
            if not chunk:
                raise ConnectionError("Connection closed during handshake wait")
            pstrlen_byte += chunk
        pstrlen = pstrlen_byte[0]

        hs_size = 1 + pstrlen + 8 + 32 + 20
        remaining = hs_size - 1
        rest = b''
        while len(rest) < remaining:
            chunk = await self.reader.read(remaining - len(rest))
            if not chunk:
                raise ConnectionError("Connection closed during handshake wait")
            rest += chunk

        full_data = pstrlen_byte + rest
        info_hash_recv, peer_id_recv, reserved = MessageProtocol.decode_handshake(full_data)
        if info_hash_recv != self.info_hash:
            raise ValueError("Info hash mismatch")
        self.remote_peer_id = peer_id_recv

        hs_msg = MessageProtocol.encode_handshake(self.info_hash, self.peer_id)
        await self.transport._send_raw(hs_msg)

        self.transport.reader = self.reader
        self.transport.writer = self.writer
        await self.transport.do_handshake(self.is_initiator)
        self._handshake_done = True
        return peer_id_recv

    def set_message_handler(self, handler: Callable):
        self._message_handler = handler

    async def start_message_loop(self):
        self._running = True
        try:
            while self._running:
                if not self._handshake_done:
                    break
                try:
                    data = await self.transport.recv_encrypted()
                except (ConnectionError, Exception):
                    break
                if not data:
                    break
                await self._process_message(data)
        except Exception:
            pass
        finally:
            self._running = False

    async def _process_message(self, data: bytes):
        if len(data) == 0:
            return
        if len(data) >= 4:
            msg_len = struct.unpack('!I', data[:4])[0]
            msg_body = data[4:4 + msg_len]
        else:
            msg_body = data
        msg_type, payload = MessageProtocol.decode_message(msg_body)
        msg_type = MessageType(msg_type)

        if msg_type == MessageType.CHOKE:
            self.peer_choked = True
        elif msg_type == MessageType.UNCHOKE:
            self.peer_choked = False
        elif msg_type == MessageType.INTERESTED:
            self.peer_interested = True
        elif msg_type == MessageType.NOT_INTERESTED:
            self.peer_interested = False
        elif msg_type == MessageType.HAVE:
            piece_idx = MessageProtocol.decode_have(payload)
            self.remote_bitfield.add(piece_idx)
        elif msg_type == MessageType.BITFIELD:
            bf_bytes = MessageProtocol.decode_bitfield(payload)
            self.remote_bitfield = MessageProtocol.pieces_from_bitfield(bf_bytes)
        elif msg_type == MessageType.PIECE:
            pass
        elif msg_type == MessageType.REQUEST:
            pass
        elif msg_type == MessageType.CANCEL:
            pass

        if self._message_handler:
            await self._message_handler(self, msg_type, payload)

    async def send_bitfield(self, have_pieces: set, num_pieces: int):
        bf = MessageProtocol.bitfield_from_pieces(have_pieces, num_pieces)
        msg = MessageProtocol.encode_bitfield(bf)
        await self.transport.send_encrypted(msg)

    async def send_interested(self):
        self.interested = True
        msg = MessageProtocol.encode_message(MessageType.INTERESTED)
        await self.transport.send_encrypted(msg)

    async def send_not_interested(self):
        self.interested = False
        msg = MessageProtocol.encode_message(MessageType.NOT_INTERESTED)
        await self.transport.send_encrypted(msg)

    async def send_choke(self):
        self.choked = True
        msg = MessageProtocol.encode_message(MessageType.CHOKE)
        await self.transport.send_encrypted(msg)

    async def send_unchoke(self):
        self.choked = False
        msg = MessageProtocol.encode_message(MessageType.UNCHOKE)
        await self.transport.send_encrypted(msg)

    async def send_have(self, piece_index: int):
        msg = MessageProtocol.encode_have(piece_index)
        await self.transport.send_encrypted(msg)

    async def send_request(self, index: int, begin: int, length: int):
        msg = MessageProtocol.encode_request(index, begin, length)
        await self.transport.send_encrypted(msg)

    async def send_piece(self, index: int, begin: int, block: bytes):
        msg = MessageProtocol.encode_piece(index, begin, block)
        await self.transport.send_encrypted(msg)

    async def send_cancel(self, index: int, begin: int, length: int):
        msg = MessageProtocol.encode_cancel(index, begin, length)
        await self.transport.send_encrypted(msg)

    def close(self):
        self._running = False
        self.transport.close()

    @property
    def is_alive(self) -> bool:
        return self._running
