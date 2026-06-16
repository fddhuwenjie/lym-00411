import asyncio
import hashlib
import json
import os
import struct
import time
from typing import Dict, List, Optional, Set, Tuple, Callable

from p2p_share.bencode import bencode, bdecode
from p2p_share.merkle import MerkleTree
from p2p_share.protocol import MessageProtocol, MessageType
from p2p_share.piece_manager import PieceManager
from p2p_share.rate_limiter import RateLimiter
from p2p_share.peer_connection import PeerConnection
from p2p_share.dht.kademlia import DHTNode, Contact
from p2p_share.tracker import TrackerServer


PIECE_SIZE = 256 * 1024
MAX_PEERS = 30
PEER_ID_LENGTH = 20


def generate_peer_id() -> bytes:
    return b'-PS1000-' + os.urandom(12)


class TorrentFile:
    def __init__(self, path: List[str], size: int, global_offset: int):
        self.path = path
        self.size = size
        self.global_offset = global_offset

    def get_piece_range(self, piece_size: int) -> Tuple[int, int]:
        start_piece = self.global_offset // piece_size
        end_byte = self.global_offset + self.size
        end_piece = (end_byte + piece_size - 1) // piece_size - 1
        return start_piece, end_piece

    def get_relative_offset(self, global_offset: int) -> int:
        return global_offset - self.global_offset

    def to_dict(self) -> dict:
        return {
            'path': self.path,
            'size': self.size,
            'global_offset': self.global_offset,
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'TorrentFile':
        return cls(
            path=d['path'],
            size=d['size'],
            global_offset=d['global_offset'],
        )


class TorrentInfo:
    def __init__(self, info_hash: bytes, name: str, piece_size: int,
                 num_pieces: int, total_size: int, merkle_root: bytes,
                 piece_hashes: List[bytes], files: Optional[List[TorrentFile]] = None):
        self.info_hash = info_hash
        self.name = name
        self.piece_size = piece_size
        self.num_pieces = num_pieces
        self.total_size = total_size
        self.merkle_root = merkle_root
        self.piece_hashes = piece_hashes
        self.files = files or [TorrentFile([name], total_size, 0)]

    def is_multi_file(self) -> bool:
        return len(self.files) > 1

    def get_file_by_index(self, index: int) -> Optional[TorrentFile]:
        if 0 <= index < len(self.files):
            return self.files[index]
        return None

    def get_file_by_path(self, path: List[str]) -> Optional[TorrentFile]:
        for f in self.files:
            if f.path == path:
                return f
        return None

    def find_files_for_piece(self, piece_index: int) -> List[TorrentFile]:
        result = []
        piece_start = piece_index * self.piece_size
        piece_end = (piece_index + 1) * self.piece_size
        for f in self.files:
            file_start = f.global_offset
            file_end = f.global_offset + f.size
            if file_start < piece_end and file_end > piece_start:
                result.append(f)
        return result

    def get_file_piece_range(self, file_index: int) -> Optional[Tuple[int, int]]:
        f = self.get_file_by_index(file_index)
        if f:
            return f.get_piece_range(self.piece_size)
        return None

    def to_dict(self) -> dict:
        return {
            'info_hash': self.info_hash.hex(),
            'name': self.name,
            'piece_size': self.piece_size,
            'num_pieces': self.num_pieces,
            'total_size': self.total_size,
            'merkle_root': self.merkle_root.hex(),
            'piece_hashes': [h.hex() for h in self.piece_hashes],
            'files': [f.to_dict() for f in self.files],
        }

    @classmethod
    def from_dict(cls, d: dict) -> 'TorrentInfo':
        files = [TorrentFile.from_dict(f) for f in d.get('files', [])]
        return cls(
            info_hash=bytes.fromhex(d['info_hash']),
            name=d['name'],
            piece_size=d['piece_size'],
            num_pieces=d['num_pieces'],
            total_size=d['total_size'],
            merkle_root=bytes.fromhex(d['merkle_root']),
            piece_hashes=[bytes.fromhex(h) for h in d['piece_hashes']],
            files=files if files else None,
        )

    def serialize(self) -> bytes:
        return json.dumps(self.to_dict()).encode()

    @classmethod
    def deserialize(cls, data: bytes) -> 'TorrentInfo':
        return cls.from_dict(json.loads(data))


class P2PClient:
    def __init__(self, host: str = '127.0.0.1', port: int = 0,
                 upload_rate: Optional[int] = None,
                 super_seed: bool = False,
                 max_unchoked: int = 4):
        self.host = host
        self.port = port
        self.peer_id = generate_peer_id()
        self.upload_limiter = RateLimiter(upload_rate)
        self.super_seed = super_seed
        self.max_unchoked = max_unchoked

        self.torrent: Optional[TorrentInfo] = None
        self.merkle_tree: Optional[MerkleTree] = None
        self.piece_manager: Optional[PieceManager] = None
        self.file_data: Optional[bytearray] = None
        self.piece_data: Dict[int, bytes] = {}
        self.output_dir: Optional[str] = None

        self.peers: Dict[str, PeerConnection] = {}
        self.blacklisted_peers: Set[str] = set()
        self._server = None
        self._running = False
        self._dht: Optional[DHTNode] = None
        self._tracker_url: Optional[str] = None

        self._download_complete = False
        self._complete_event = asyncio.Event()

        self._pending_requests: Dict[Tuple[str, int], asyncio.Future] = {}
        self._active_requests: Dict[str, Set[int]] = {}

        self._on_complete_callback: Optional[Callable] = None
        self._on_progress_callback: Optional[Callable] = None

        self._resume_file: Optional[str] = None

        self._last_progress_time = 0.0
        self._last_downloaded_bytes = 0
        self._total_downloaded_bytes = 0
        self._current_speed = 0.0

        self._unchoke_interval = 10.0
        self._last_unchoke_time = 0.0

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_incoming, self.host, self.port
        )
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        self._running = True

    async def stop(self):
        self._running = False
        for pc in list(self.peers.values()):
            pc.close()
        self.peers.clear()
        if self._server:
            self._server.close()
            await self._server.wait_closed()
        if self._dht:
            await self._dht.stop()

    def on_progress(self, callback: Callable):
        self._on_progress_callback = callback

    def set_priority_file(self, file_index: int, priority: int = 100):
        if not self.torrent or not self.piece_manager:
            return
        piece_range = self.torrent.get_file_piece_range(file_index)
        if piece_range:
            start, end = piece_range
            pieces = set(range(start, end + 1))
            self.piece_manager.set_priority_pieces(pieces, priority)

    def clear_priority(self):
        if self.piece_manager:
            self.piece_manager.clear_priority()

    def is_peer_blacklisted(self, addr: str) -> bool:
        return addr in self.blacklisted_peers

    def blacklist_peer(self, addr: str):
        self.blacklisted_peers.add(addr)
        if addr in self.peers:
            pc = self.peers.pop(addr)
            pc.is_blacklisted = True
            try:
                pc.close()
            except Exception:
                pass
        if self.piece_manager:
            self.piece_manager.remove_peer(addr)
        self._active_requests.pop(addr, None)

    async def share_file(self, filepath: str, tracker_url: Optional[str] = None,
                         dht_bootstrap: Optional[List[Tuple[str, int]]] = None) -> TorrentInfo:
        with open(filepath, 'rb') as f:
            data = f.read()

        name = os.path.basename(filepath)
        total_size = len(data)
        num_pieces = (total_size + PIECE_SIZE - 1) // PIECE_SIZE

        self.merkle_tree = MerkleTree.from_data(data, PIECE_SIZE)
        piece_hashes = self.merkle_tree.piece_hashes

        files = [TorrentFile([name], total_size, 0)]
        files_data = b''.join(f.to_dict().__repr__().encode() for f in files)

        info_hash = hashlib.sha256(
            name.encode() + struct.pack('!II', PIECE_SIZE, total_size) +
            self.merkle_tree.root_hash + files_data
        ).digest()

        self.torrent = TorrentInfo(
            info_hash=info_hash, name=name, piece_size=PIECE_SIZE,
            num_pieces=num_pieces, total_size=total_size,
            merkle_root=self.merkle_tree.root_hash,
            piece_hashes=piece_hashes, files=files
        )
        self.file_data = bytearray(data)
        self.piece_manager = PieceManager(num_pieces, is_seeder=True, super_seed_mode=self.super_seed)

        if tracker_url:
            self._tracker_url = tracker_url
            await self._announce_to_tracker('started')

        if dht_bootstrap:
            await self._start_dht(dht_bootstrap)

        asyncio.ensure_future(self._accept_loop())
        asyncio.ensure_future(self._choke_manage_loop())
        return self.torrent

    async def share_directory(self, dirpath: str, tracker_url: Optional[str] = None,
                              dht_bootstrap: Optional[List[Tuple[str, int]]] = None) -> TorrentInfo:
        name = os.path.basename(os.path.normpath(dirpath))
        files: List[TorrentFile] = []
        global_offset = 0
        combined_data = bytearray()

        file_list = []
        for root, dirs, filenames in os.walk(dirpath):
            for fname in sorted(filenames):
                full_path = os.path.join(root, fname)
                rel_path = os.path.relpath(full_path, dirpath)
                path_parts = rel_path.split(os.sep)
                file_list.append((full_path, path_parts))

        file_list.sort(key=lambda x: x[1])

        for full_path, path_parts in file_list:
            size = os.path.getsize(full_path)
            files.append(TorrentFile(path_parts, size, global_offset))
            with open(full_path, 'rb') as f:
                combined_data.extend(f.read())
            global_offset += size

        total_size = len(combined_data)
        num_pieces = (total_size + PIECE_SIZE - 1) // PIECE_SIZE
        data = bytes(combined_data)

        self.merkle_tree = MerkleTree.from_data(data, PIECE_SIZE)
        piece_hashes = self.merkle_tree.piece_hashes

        files_data = b''.join(f.to_dict().__repr__().encode() for f in files)
        info_hash = hashlib.sha256(
            name.encode() + struct.pack('!II', PIECE_SIZE, total_size) +
            self.merkle_tree.root_hash + files_data
        ).digest()

        self.torrent = TorrentInfo(
            info_hash=info_hash, name=name, piece_size=PIECE_SIZE,
            num_pieces=num_pieces, total_size=total_size,
            merkle_root=self.merkle_tree.root_hash,
            piece_hashes=piece_hashes, files=files
        )
        self.file_data = bytearray(data)
        self.piece_manager = PieceManager(num_pieces, is_seeder=True, super_seed_mode=self.super_seed)

        if tracker_url:
            self._tracker_url = tracker_url
            await self._announce_to_tracker('started')

        if dht_bootstrap:
            await self._start_dht(dht_bootstrap)

        asyncio.ensure_future(self._accept_loop())
        asyncio.ensure_future(self._choke_manage_loop())
        return self.torrent

    async def download_file(self, torrent: TorrentInfo, output_path: str,
                            tracker_url: Optional[str] = None,
                            dht_bootstrap: Optional[List[Tuple[str, int]]] = None,
                            resume_file: Optional[str] = None,
                            priority_files: Optional[List[int]] = None):
        self.torrent = torrent
        self.merkle_tree = MerkleTree(torrent.piece_hashes)
        self.piece_manager = PieceManager(torrent.num_pieces, is_seeder=False)
        self.file_data = bytearray(torrent.total_size)
        self._resume_file = resume_file
        self.output_dir = output_path if torrent.is_multi_file() else os.path.dirname(output_path)

        if priority_files:
            for fi in priority_files:
                self.set_priority_file(fi)

        if resume_file and os.path.exists(resume_file):
            await self._load_resume(resume_file)

        if tracker_url:
            self._tracker_url = tracker_url
            await self._announce_to_tracker('started')
            await self._discover_peers_from_tracker()

        if dht_bootstrap:
            await self._start_dht(dht_bootstrap)
            await self._discover_peers_from_dht()

        asyncio.ensure_future(self._accept_loop())
        asyncio.ensure_future(self._download_loop())
        asyncio.ensure_future(self._progress_report_loop())
        asyncio.ensure_future(self._choke_manage_loop())

    async def wait_for_complete(self, timeout: float = 300) -> bool:
        try:
            await asyncio.wait_for(self._complete_event.wait(), timeout=timeout)
            return True
        except asyncio.TimeoutError:
            return False

    def on_complete(self, callback: Callable):
        self._on_complete_callback = callback

    async def _start_dht(self, bootstrap_nodes: List[Tuple[str, int]]):
        self._dht = DHTNode(ip=self.host)
        await self._dht.start()
        await self._dht.bootstrap(bootstrap_nodes)

    async def _announce_to_tracker(self, event: str = ''):
        if not self._tracker_url or not self.torrent:
            return
        try:
            parsed = self._tracker_url.replace('http://', '').split('/')
            host_port = parsed[0].split(':')
            host = host_port[0]
            port = int(host_port[1]) if len(host_port) > 1 else 80

            reader, writer = await asyncio.open_connection(host, port)
            params = (
                f"info_hash={self.torrent.info_hash.decode('latin-1')}"
                f"&peer_id={self.peer_id.decode('latin-1')}"
                f"&port={self.port}"
                f"&uploaded=0"
                f"&downloaded={len(self.piece_manager.have_pieces) * self.torrent.piece_size}"
                f"&left={len(self.piece_manager.missing_pieces) * self.torrent.piece_size}"
            )
            if event:
                params += f"&event={event}"
            request = f"GET /?{params} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
            writer.write(request.encode())
            await writer.drain()

            response_data = b''
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                response_data += chunk
            writer.close()

            header_end = response_data.find(b'\r\n\r\n')
            if header_end != -1:
                body = response_data[header_end + 4:]
                result = bdecode(body)
                if b'peers' in result:
                    for peer_info in result[b'peers']:
                        ip = peer_info.get(b'ip', b'')
                        port = peer_info.get(b'port', 0)
                        if isinstance(ip, bytes):
                            ip = ip.decode()
                        await self._connect_to_peer(ip, port)
        except Exception:
            pass

    async def _discover_peers_from_tracker(self):
        await self._announce_to_tracker()

    async def _discover_peers_from_dht(self):
        if not self._dht or not self.torrent:
            return
        key = hashlib.sha1(self.torrent.info_hash).digest()
        value_data = json.dumps({
            'ip': self.host,
            'port': self.port,
            'info_hash': self.torrent.info_hash.hex(),
        }).encode()
        await self._dht.store(key, value_data)

        await asyncio.sleep(0.5)

        result = await self._dht.find_value(key)
        if result:
            try:
                info = json.loads(result)
                ip = info.get('ip', '127.0.0.1')
                port = info.get('port', 0)
                if f"{ip}:{port}" != f"{self.host}:{self.port}":
                    await self._connect_to_peer(ip, port)
            except Exception:
                pass

        closest = await self._dht.iterative_find_node(key)
        for contact in closest:
            if f"{contact.ip}:{contact.port}" != f"{self.host}:{self.port}":
                await self._connect_to_peer(contact.ip, contact.port)

    async def _connect_to_peer(self, ip: str, port: int):
        if len(self.peers) >= MAX_PEERS:
            return
        peer_addr = f"{ip}:{port}"
        if peer_addr in self.peers:
            return
        if peer_addr == f"{self.host}:{self.port}":
            return
        if self.is_peer_blacklisted(peer_addr):
            return

        try:
            reader, writer = await asyncio.open_connection(ip, port)
            pc = PeerConnection(reader, writer, self.torrent.info_hash, self.peer_id, is_initiator=True)
            await pc.do_handshake()

            await pc.send_bitfield(self.piece_manager.have_pieces, self.torrent.num_pieces)
            if not self.piece_manager.is_complete():
                await pc.send_interested()

            self.peers[peer_addr] = pc
            self.piece_manager.add_peer(peer_addr, pc.remote_bitfield)
            pc.set_message_handler(self._handle_peer_message)
            asyncio.ensure_future(pc.start_message_loop())
        except Exception:
            pass

    async def _handle_incoming(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if not self.torrent:
            writer.close()
            return
        if len(self.peers) >= MAX_PEERS:
            writer.close()
            return

        peer_addr = writer.get_extra_info('peername')
        addr_str = f"{peer_addr[0]}:{peer_addr[1]}" if peer_addr else "unknown"

        if self.is_peer_blacklisted(addr_str):
            writer.close()
            return

        try:
            pc = PeerConnection(reader, writer, self.torrent.info_hash, self.peer_id, is_initiator=False)
            await pc.wait_for_handshake()

            await pc.send_bitfield(self.piece_manager.have_pieces, self.torrent.num_pieces)
            if not self.piece_manager.is_complete():
                await pc.send_interested()

            self.peers[addr_str] = pc
            self.piece_manager.add_peer(addr_str, pc.remote_bitfield)
            pc.set_message_handler(self._handle_peer_message)
            asyncio.ensure_future(pc.start_message_loop())
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    async def _accept_loop(self):
        pass

    async def _progress_report_loop(self):
        while self._running and not self._download_complete:
            await asyncio.sleep(1.0)
            await self._report_progress()

    async def _report_progress(self):
        if not self._on_progress_callback or not self.torrent:
            return

        now = time.monotonic()
        current_have_bytes = len(self.piece_manager.have_pieces) * self.torrent.piece_size
        elapsed = now - self._last_progress_time if self._last_progress_time > 0 else 1.0
        bytes_delta = current_have_bytes - self._last_downloaded_bytes
        self._current_speed = bytes_delta / max(elapsed, 0.001)
        self._last_progress_time = now
        self._last_downloaded_bytes = current_have_bytes
        self._total_downloaded_bytes = current_have_bytes

        total_speed = self._current_speed
        remaining_bytes = self.torrent.total_size - current_have_bytes
        eta_seconds = remaining_bytes / total_speed if total_speed > 0 else float('inf')

        file_progresses = []
        for i, tf in enumerate(self.torrent.files):
            start_piece, end_piece = tf.get_piece_range(self.torrent.piece_size)
            file_total_pieces = end_piece - start_piece + 1
            file_have_pieces = len(self.piece_manager.have_pieces & set(range(start_piece, end_piece + 1)))
            percentage = (file_have_pieces / file_total_pieces) * 100.0 if file_total_pieces > 0 else 100.0

            file_start = tf.global_offset
            file_end = tf.global_offset + tf.size
            overlapping_have = 0
            for p in self.piece_manager.have_pieces:
                p_start = p * self.torrent.piece_size
                p_end = (p + 1) * self.torrent.piece_size
                overlap_start = max(p_start, file_start)
                overlap_end = min(p_end, file_end)
                if overlap_end > overlap_start:
                    overlapping_have += (overlap_end - overlap_start)
            percentage = (overlapping_have / tf.size) * 100.0 if tf.size > 0 else 100.0

            file_progresses.append({
                'file_index': i,
                'path': tf.path,
                'size': tf.size,
                'downloaded': overlapping_have,
                'percentage': percentage,
            })

        progress_data = {
            'total_percentage': self.piece_manager.get_download_progress() * 100.0,
            'total_downloaded': current_have_bytes,
            'total_size': self.torrent.total_size,
            'speed_bytes_per_sec': total_speed,
            'eta_seconds': eta_seconds,
            'peers_count': len(self.peers),
            'files': file_progresses,
        }

        try:
            result = self._on_progress_callback(progress_data)
            if asyncio.iscoroutine(result):
                await result
        except Exception:
            pass

    async def _choke_manage_loop(self):
        while self._running:
            await asyncio.sleep(self._unchoke_interval)
            await self._manage_unchokes()

    async def _manage_unchokes(self):
        if not self.peers:
            return

        interested_peers = [
            (addr, pc) for addr, pc in self.peers.items()
            if pc.peer_interested and not pc.is_blacklisted and pc.is_alive
        ]

        interested_peers.sort(key=lambda x: x[1].reputation_score, reverse=True)

        unchoked_count = 0
        for addr, pc in interested_peers:
            should_unchoke = unchoked_count < self.max_unchoked
            if should_unchoke and pc.choked:
                try:
                    await pc.send_unchoke()
                except Exception:
                    pass
            elif not should_unchoke and not pc.choked:
                try:
                    await pc.send_choke()
                except Exception:
                    pass
            if should_unchoke:
                unchoked_count += 1

    async def _download_loop(self):
        while self._running and not self._download_complete:
            if not self.peers:
                await asyncio.sleep(1)
                continue

            for addr, pc in list(self.peers.items()):
                if pc.peer_choked or not pc._handshake_done or pc.is_blacklisted:
                    continue
                if addr not in self._active_requests:
                    self._active_requests[addr] = set()

                piece_idx = self.piece_manager.select_piece(addr)
                if piece_idx is not None:
                    self._active_requests[addr].add(piece_idx)
                    try:
                        begin = 0
                        length = self._piece_length(piece_idx)
                        await pc.send_request(piece_idx, begin, length)
                    except Exception:
                        self.piece_manager.cancel_request(addr, piece_idx)

            await asyncio.sleep(0.1)

    def _piece_length(self, index: int) -> int:
        if not self.torrent:
            return PIECE_SIZE
        if index == self.torrent.num_pieces - 1:
            remainder = self.torrent.total_size % self.torrent.piece_size
            return remainder if remainder != 0 else self.torrent.piece_size
        return self.torrent.piece_size

    async def _handle_peer_message(self, pc: PeerConnection, msg_type: MessageType, payload: bytes):
        addr = None
        for a, p in self.peers.items():
            if p is pc:
                addr = a
                break
        if addr is None:
            return
        if pc.is_blacklisted:
            return

        if msg_type == MessageType.UNCHOKE:
            pass

        elif msg_type == MessageType.CHOKE:
            if addr in self._active_requests:
                for piece_idx in self._active_requests[addr]:
                    self.piece_manager.cancel_request(addr, piece_idx)
                self._active_requests[addr].clear()

        elif msg_type == MessageType.BITFIELD:
            bf = MessageProtocol.decode_bitfield(payload)
            pieces = MessageProtocol.pieces_from_bitfield(bf)
            self.piece_manager.add_peer(addr, pieces)
            pc.remote_bitfield = pieces

        elif msg_type == MessageType.HAVE:
            piece_idx = MessageProtocol.decode_have(payload)
            self.piece_manager.update_peer_have(addr, piece_idx)
            pc.remote_bitfield.add(piece_idx)

        elif msg_type == MessageType.PIECE:
            index, begin, block = MessageProtocol.decode_piece(payload)
            await self._handle_piece_received(addr, index, begin, block)

        elif msg_type == MessageType.REQUEST:
            index, begin, length = MessageProtocol.decode_request(payload)
            await self._handle_piece_request(addr, pc, index, begin, length)

        elif msg_type == MessageType.INTERESTED:
            active_unchoked = sum(1 for p in self.peers.values() if not p.choked and p.peer_interested)
            if pc.should_unchoke(active_unchoked, self.max_unchoked):
                await pc.send_unchoke()
            elif self.piece_manager.is_seeder or self.piece_manager.is_complete():
                await pc.send_unchoke()

        elif msg_type == MessageType.CANCEL:
            index, begin, length = MessageProtocol.decode_cancel(payload)
            pass

    async def _handle_piece_received(self, peer_addr: str, index: int, begin: int, block: bytes):
        if not self.torrent or not self.merkle_tree:
            return
        if index in self.piece_manager.have_pieces:
            return
        if peer_addr not in self.peers:
            return

        pc = self.peers[peer_addr]
        pc.record_download(len(block))

        expected_hash = self.merkle_tree.get_piece_hash(index)
        actual_hash = hashlib.sha256(block).digest()
        if actual_hash != expected_hash:
            self.piece_manager.cancel_request(peer_addr, index)
            should_blacklist = pc.record_bad_piece()
            if should_blacklist:
                self.blacklist_peer(peer_addr)
            return

        if index in self.piece_data:
            existing = self.piece_data[index]
            new_data = existing[:begin] + block + existing[begin + len(block):]
            self.piece_data[index] = new_data
        else:
            piece_len = self._piece_length(index)
            data = bytearray(piece_len)
            data[begin:begin + len(block)] = block
            self.piece_data[index] = bytes(data)

        current_piece = self.piece_data[index]
        if len(current_piece) >= self._piece_length(index):
            final_hash = hashlib.sha256(current_piece[:self._piece_length(index)]).digest()
            if final_hash == expected_hash:
                self.file_data[index * self.torrent.piece_size:
                               index * self.torrent.piece_size + len(current_piece)] = current_piece
                self.piece_manager.mark_piece_downloaded(index)
                pc.record_good_piece()
                if peer_addr in self._active_requests:
                    self._active_requests[peer_addr].discard(index)

                for addr, p in self.peers.items():
                    try:
                        await p.send_have(index)
                    except Exception:
                        pass

                if self._resume_file:
                    await self._save_resume()

                if self.piece_manager.is_complete():
                    self._download_complete = True
                    self._complete_event.set()
                    await self._report_progress()
                    if self._on_complete_callback:
                        result = self._on_complete_callback()
                        if asyncio.iscoroutine(result):
                            await result
            else:
                self.piece_manager.cancel_request(peer_addr, index)
                self.piece_data.pop(index, None)
                should_blacklist = pc.record_bad_piece()
                if should_blacklist:
                    self.blacklist_peer(peer_addr)

    async def _handle_piece_request(self, peer_addr: str, pc: PeerConnection,
                                     index: int, begin: int, length: int):
        if not self.torrent or not self.file_data:
            return
        if index not in self.piece_manager.have_pieces:
            return
        if pc.choked or pc.is_blacklisted:
            return

        piece_start = index * self.torrent.piece_size
        block_data = self.file_data[piece_start + begin:piece_start + begin + length]

        await self.upload_limiter.acquire(len(block_data))
        try:
            await pc.send_piece(index, begin, block_data)
        except Exception:
            pass

    async def _save_resume(self):
        if not self._resume_file or not self.torrent:
            return
        data = {
            'info_hash': self.torrent.info_hash.hex(),
            'have_pieces': sorted(list(self.piece_manager.have_pieces)),
        }
        with open(self._resume_file, 'w') as f:
            json.dump(data, f)

    async def _load_resume(self, resume_file: str):
        if not self.torrent:
            return
        try:
            with open(resume_file, 'r') as f:
                data = json.load(f)
            for idx in data.get('have_pieces', []):
                piece_start = idx * self.torrent.piece_size
                piece_len = self._piece_length(idx)
                piece = bytes(self.file_data[piece_start:piece_start + piece_len])
                piece_hash = hashlib.sha256(piece).digest()
                if piece_hash == self.merkle_tree.get_piece_hash(idx):
                    self.piece_manager.have_pieces.add(idx)
                    self.piece_manager.missing_pieces.discard(idx)
        except Exception:
            pass

    def save_to_file(self, output_path: str):
        if self.file_data is None or not self.torrent:
            return

        if self.torrent.is_multi_file():
            base_dir = output_path
            os.makedirs(base_dir, exist_ok=True)

            for tf in self.torrent.files:
                file_path = os.path.join(base_dir, *tf.path)
                file_dir = os.path.dirname(file_path)
                if file_dir:
                    os.makedirs(file_dir, exist_ok=True)

                start = tf.global_offset
                end = start + tf.size
                file_content = bytes(self.file_data[start:end])
                with open(file_path, 'wb') as f:
                    f.write(file_content)
        else:
            with open(output_path, 'wb') as f:
                f.write(self.file_data)

    def get_stats(self) -> dict:
        return {
            'peers': len(self.peers),
            'progress': self.piece_manager.get_download_progress() if self.piece_manager else 0,
            'have_pieces': len(self.piece_manager.have_pieces) if self.piece_manager else 0,
            'total_pieces': self.piece_manager.num_pieces if self.piece_manager else 0,
            'blacklisted_peers': len(self.blacklisted_peers),
            'download_speed': self._current_speed,
        }

    def get_peer_stats(self) -> Dict[str, dict]:
        return {addr: pc.get_stats() for addr, pc in self.peers.items()}


async def create_torrent_file(filepath: str, output_path: str) -> TorrentInfo:
    with open(filepath, 'rb') as f:
        data = f.read()
    name = os.path.basename(filepath)
    total_size = len(data)
    num_pieces = (total_size + PIECE_SIZE - 1) // PIECE_SIZE
    merkle_tree = MerkleTree.from_data(data, PIECE_SIZE)
    files = [TorrentFile([name], total_size, 0)]
    files_data = b''.join(f.to_dict().__repr__().encode() for f in files)
    info_hash = hashlib.sha256(
        name.encode() + struct.pack('!II', PIECE_SIZE, total_size) +
        merkle_tree.root_hash + files_data
    ).digest()
    torrent = TorrentInfo(
        info_hash=info_hash, name=name, piece_size=PIECE_SIZE,
        num_pieces=num_pieces, total_size=total_size,
        merkle_root=merkle_tree.root_hash,
        piece_hashes=merkle_tree.piece_hashes,
        files=files
    )
    with open(output_path, 'wb') as f:
        f.write(torrent.serialize())
    return torrent


async def create_torrent_directory(dirpath: str, output_path: str) -> TorrentInfo:
    name = os.path.basename(os.path.normpath(dirpath))
    files: List[TorrentFile] = []
    global_offset = 0
    combined_data = bytearray()

    file_list = []
    for root, dirs, filenames in os.walk(dirpath):
        for fname in sorted(filenames):
            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, dirpath)
            path_parts = rel_path.split(os.sep)
            file_list.append((full_path, path_parts))

    file_list.sort(key=lambda x: x[1])

    for full_path, path_parts in file_list:
        size = os.path.getsize(full_path)
        files.append(TorrentFile(path_parts, size, global_offset))
        with open(full_path, 'rb') as f:
            combined_data.extend(f.read())
        global_offset += size

    total_size = len(combined_data)
    num_pieces = (total_size + PIECE_SIZE - 1) // PIECE_SIZE
    data = bytes(combined_data)
    merkle_tree = MerkleTree.from_data(data, PIECE_SIZE)
    files_data = b''.join(f.to_dict().__repr__().encode() for f in files)
    info_hash = hashlib.sha256(
        name.encode() + struct.pack('!II', PIECE_SIZE, total_size) +
        merkle_tree.root_hash + files_data
    ).digest()
    torrent = TorrentInfo(
        info_hash=info_hash, name=name, piece_size=PIECE_SIZE,
        num_pieces=num_pieces, total_size=total_size,
        merkle_root=merkle_tree.root_hash,
        piece_hashes=merkle_tree.piece_hashes,
        files=files
    )
    with open(output_path, 'wb') as f:
        f.write(torrent.serialize())
    return torrent


async def load_torrent_file(filepath: str) -> TorrentInfo:
    with open(filepath, 'rb') as f:
        data = f.read()
    return TorrentInfo.deserialize(data)
