import asyncio
import struct
import time
from typing import Optional, Callable, Tuple, Deque
from collections import deque
from p2p_share.crypto import EncryptedTransport
from p2p_share.protocol import MessageProtocol, MessageType


class PeerConnection:
    MAX_PEER_ID = 20
    SPEED_WINDOW_SECONDS = 10.0
    MAX_BAD_PIECES = 3
    BAD_PIECE_WINDOW = 60.0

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

        self.bytes_uploaded = 0
        self.bytes_downloaded = 0
        self.upload_speed_history: Deque[Tuple[float, int]] = deque()
        self.download_speed_history: Deque[Tuple[float, int]] = deque()

        self.good_pieces = 0
        self.bad_pieces = 0
        self.bad_piece_timestamps: Deque[float] = deque()

        self.reputation_score = 50.0
        self.is_blacklisted = False
        self.first_seen = time.monotonic()

    def record_upload(self, byte_count: int):
        now = time.monotonic()
        self.bytes_uploaded += byte_count
        self.upload_speed_history.append((now, byte_count))
        self._trim_speed_history(self.upload_speed_history)
        self._update_reputation()

    def record_download(self, byte_count: int):
        now = time.monotonic()
        self.bytes_downloaded += byte_count
        self.download_speed_history.append((now, byte_count))
        self._trim_speed_history(self.download_speed_history)

    def record_good_piece(self):
        self.good_pieces += 1
        self._update_reputation()

    def record_bad_piece(self) -> bool:
        now = time.monotonic()
        self.bad_pieces += 1
        self.bad_piece_timestamps.append(now)
        while self.bad_piece_timestamps and (now - self.bad_piece_timestamps[0]) > self.BAD_PIECE_WINDOW:
            self.bad_piece_timestamps.popleft()
        self._update_reputation()
        return len(self.bad_piece_timestamps) >= self.MAX_BAD_PIECES

    def _trim_speed_history(self, history: Deque[Tuple[float, int]]):
        now = time.monotonic()
        while history and (now - history[0][0]) > self.SPEED_WINDOW_SECONDS:
            history.popleft()

    def get_upload_speed(self) -> float:
        self._trim_speed_history(self.upload_speed_history)
        if not self.upload_speed_history:
            return 0.0
        now = time.monotonic()
        elapsed = max(now - self.upload_speed_history[0][0], 0.001)
        total = sum(b for _, b in self.upload_speed_history)
        return total / elapsed

    def get_download_speed(self) -> float:
        self._trim_speed_history(self.download_speed_history)
        if not self.download_speed_history:
            return 0.0
        now = time.monotonic()
        elapsed = max(now - self.download_speed_history[0][0], 0.001)
        total = sum(b for _, b in self.download_speed_history)
        return total / elapsed

    def get_error_rate(self) -> float:
        total = self.good_pieces + self.bad_pieces
        if total == 0:
            return 0.0
        return self.bad_pieces / total

    def _update_reputation(self):
        upload_speed = self.get_upload_speed()
        error_rate = self.get_error_rate()

        speed_score = min(upload_speed / (1024 * 1024), 1.0) * 40.0
        quality_score = (1.0 - error_rate) * 40.0
        base_score = 20.0

        self.reputation_score = base_score + speed_score + quality_score
        self.reputation_score = max(0.0, min(100.0, self.reputation_score))

    def should_unchoke(self, active_unchoked: int, max_unchoked: int) -> bool:
        if self.is_blacklisted:
            return False
        if not self.peer_interested:
            return False
        if active_unchoked < max_unchoked:
            return True
        return False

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
        self.record_upload(len(block))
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

    def get_stats(self) -> dict:
        return {
            'upload_speed': self.get_upload_speed(),
            'download_speed': self.get_download_speed(),
            'bytes_uploaded': self.bytes_uploaded,
            'bytes_downloaded': self.bytes_downloaded,
            'good_pieces': self.good_pieces,
            'bad_pieces': self.bad_pieces,
            'error_rate': self.get_error_rate(),
            'reputation': self.reputation_score,
            'blacklisted': self.is_blacklisted,
        }
