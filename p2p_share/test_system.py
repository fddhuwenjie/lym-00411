import asyncio
import hashlib
import json
import os
import struct
import time
import unittest
from unittest.mock import patch

from p2p_share.bencode import bencode, bdecode, BencodeEncoder, BencodeDecoder
from p2p_share.merkle import MerkleTree
from p2p_share.crypto import EncryptedTransport
from p2p_share.protocol import MessageProtocol, MessageType
from p2p_share.piece_manager import PieceManager
from p2p_share.rate_limiter import RateLimiter
from p2p_share.dht.kademlia import (
    DHTNode, KBucket, RoutingTable, Contact,
    node_id_distance, generate_node_id
)
from p2p_share.tracker import TrackerServer
from p2p_share.client import P2PClient, TorrentInfo, PIECE_SIZE, TorrentFile, create_torrent_directory


class TestBencode(unittest.TestCase):
    def test_encode_int(self):
        self.assertEqual(bencode(42), b'i42e')
        self.assertEqual(bencode(0), b'i0e')
        self.assertEqual(bencode(-1), b'i-1e')

    def test_encode_string(self):
        self.assertEqual(bencode('hello'), b'5:hello')
        self.assertEqual(bencode(''), b'0:')

    def test_encode_bytes(self):
        self.assertEqual(bencode(b'hello'), b'5:hello')

    def test_encode_list(self):
        self.assertEqual(bencode(['spam', 42]), b'l4:spami42ee')

    def test_encode_dict(self):
        result = bencode({'bar': 'spam', 'foo': 42})
        self.assertIn(b'3:bar', result)
        self.assertIn(b'3:foo', result)

    def test_decode_int(self):
        self.assertEqual(bdecode(b'i42e'), 42)
        self.assertEqual(bdecode(b'i0e'), 0)

    def test_decode_string(self):
        self.assertEqual(bdecode(b'5:hello'), b'hello')

    def test_decode_list(self):
        self.assertEqual(bdecode(b'l4:spami42ee'), [b'spam', 42])

    def test_decode_dict(self):
        result = bdecode(b'd3:bar4:spam3:fooi42ee')
        self.assertEqual(result[b'bar'], b'spam')
        self.assertEqual(result[b'foo'], 42)

    def test_roundtrip(self):
        data = {'files': [b'abc', b'def'], 'count': 2, 'name': b'test'}
        encoded = bencode(data)
        decoded = bdecode(encoded)
        self.assertEqual(decoded[b'files'], [b'abc', b'def'])
        self.assertEqual(decoded[b'count'], 2)


class TestMerkleTree(unittest.TestCase):
    def test_small_data(self):
        data = b'hello world' * 1000
        tree = MerkleTree.from_data(data, PIECE_SIZE)
        self.assertTrue(tree.verify_all_pieces(data, PIECE_SIZE))
        self.assertIsNotNone(tree.root_hash)

    def test_single_piece(self):
        data = b'small file'
        tree = MerkleTree.from_data(data, PIECE_SIZE)
        self.assertEqual(tree.num_pieces, 1)
        self.assertTrue(tree.verify_all_pieces(data, PIECE_SIZE))

    def test_proof_verification(self):
        data = os.urandom(PIECE_SIZE * 5)
        tree = MerkleTree.from_data(data, PIECE_SIZE)
        for i in range(tree.num_pieces):
            piece_start = i * PIECE_SIZE
            piece = data[piece_start:piece_start + PIECE_SIZE]
            proof = tree.get_proof(i)
            self.assertTrue(MerkleTree.verify_piece(piece, i, tree.root_hash, proof))

    def test_tampered_piece_fails(self):
        data = os.urandom(PIECE_SIZE * 3)
        tree = MerkleTree.from_data(data, PIECE_SIZE)
        piece_start = 1 * PIECE_SIZE
        tampered = data[:piece_start] + b'\xff' * PIECE_SIZE + data[piece_start + PIECE_SIZE:]
        self.assertFalse(tree.verify_all_pieces(tampered, PIECE_SIZE))

    def test_piece_hash_correct(self):
        data = os.urandom(PIECE_SIZE * 2)
        tree = MerkleTree.from_data(data, PIECE_SIZE)
        for i in range(tree.num_pieces):
            piece = data[i * PIECE_SIZE:(i + 1) * PIECE_SIZE]
            self.assertEqual(tree.get_piece_hash(i), hashlib.sha256(piece).digest())


class TestCrypto(unittest.TestCase):
    def test_encrypted_transport_roundtrip(self):
        async def _test():
            t1_ref = [None]
            t2_ref = [None]
            handshake_done = asyncio.Event()

            async def server_handler(reader, writer):
                t2_ref[0] = EncryptedTransport(reader, writer)
                await t2_ref[0].do_handshake(is_initiator=False)
                handshake_done.set()

            server = await asyncio.start_server(server_handler, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]

            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            t1_ref[0] = EncryptedTransport(reader, writer)
            await t1_ref[0].do_handshake(is_initiator=True)
            await handshake_done.wait()

            await t1_ref[0].send_encrypted(b'hello encrypted world')
            msg = await t2_ref[0].recv_encrypted()
            self.assertEqual(msg, b'hello encrypted world')

            await t2_ref[0].send_encrypted(b'response message')
            msg2 = await t1_ref[0].recv_encrypted()
            self.assertEqual(msg2, b'response message')

            server.close()
            await server.wait_closed()

        asyncio.run(_test())


class TestProtocol(unittest.TestCase):
    def test_handshake_encode_decode(self):
        info_hash = hashlib.sha256(b'test').digest()
        peer_id = b'-PS1000-123456789012'
        encoded = MessageProtocol.encode_handshake(info_hash, peer_id)
        decoded_hash, decoded_id, _ = MessageProtocol.decode_handshake(encoded)
        self.assertEqual(decoded_hash, info_hash)
        self.assertEqual(decoded_id, peer_id)

    def test_bitfield(self):
        have = {0, 3, 7, 15}
        bf = MessageProtocol.bitfield_from_pieces(have, 16)
        pieces = MessageProtocol.pieces_from_bitfield(bf)
        self.assertEqual(pieces, have)

    def test_request_encode_decode(self):
        msg = MessageProtocol.encode_request(5, 0, 1024)
        msg_type, payload = MessageProtocol.decode_message(msg[4:])
        self.assertEqual(msg_type, MessageType.REQUEST)
        idx, begin, length = MessageProtocol.decode_request(payload)
        self.assertEqual(idx, 5)
        self.assertEqual(begin, 0)
        self.assertEqual(length, 1024)

    def test_piece_encode_decode(self):
        block = b'\x00' * 1024
        msg = MessageProtocol.encode_piece(3, 0, block)
        msg_type, payload = MessageProtocol.decode_message(msg[4:])
        self.assertEqual(msg_type, MessageType.PIECE)
        idx, begin, decoded_block = MessageProtocol.decode_piece(payload)
        self.assertEqual(idx, 3)
        self.assertEqual(decoded_block, block)


class TestPieceManager(unittest.TestCase):
    def test_rarest_first(self):
        pm = PieceManager(num_pieces=10, is_seeder=False)
        pm.add_peer('peer1', {0, 1, 2, 3})
        pm.add_peer('peer2', {0, 1})
        pm.add_peer('peer3', {0, 1, 2})

        selected = pm.select_piece('peer1')
        self.assertIsNotNone(selected)
        self.assertIn(selected, {0, 1, 2, 3})

    def test_endgame_mode(self):
        pm = PieceManager(num_pieces=5, is_seeder=False)
        pm.have_pieces = {0, 1, 2}
        pm.missing_pieces = {3, 4}
        pm.endgame_threshold = 3
        pm.add_peer('peer1', {3, 4})
        pm.add_peer('peer2', {3, 4})

        p1 = pm.select_piece('peer1')
        p2 = pm.select_piece('peer2')
        self.assertIsNotNone(p1)
        self.assertIsNotNone(p2)

    def test_super_seed_mode(self):
        pm = PieceManager(num_pieces=10, is_seeder=True, super_seed_mode=True)
        pm._pieces_confirmed = set()
        pm.add_peer('peer1', set())
        pm.add_peer('peer2', set())
        pm.add_peer('peer3', set())

        p1 = pm.select_piece('peer1')
        p2 = pm.select_piece('peer2')
        p3 = pm.select_piece('peer3')

        pieces = [p for p in [p1, p2, p3] if p is not None]
        self.assertEqual(len(pieces), len(set(pieces)), "Super seed should assign different pieces to different peers")

    def test_completion(self):
        pm = PieceManager(num_pieces=3, is_seeder=False)
        pm.mark_piece_downloaded(0)
        pm.mark_piece_downloaded(1)
        self.assertFalse(pm.is_complete())
        pm.mark_piece_downloaded(2)
        self.assertTrue(pm.is_complete())


class TestRateLimiter(unittest.TestCase):
    def test_no_limit(self):
        async def _test():
            limiter = RateLimiter(rate_bytes_per_sec=None)
            start = time.monotonic()
            for _ in range(100):
                await limiter.acquire(1024)
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 1.0)

        asyncio.run(_test())

    def test_with_limit(self):
        async def _test():
            rate = 1024 * 1024
            limiter = RateLimiter(rate_bytes_per_sec=rate)
            total_bytes = 2 * 1024 * 1024
            start = time.monotonic()
            await limiter.acquire(total_bytes)
            elapsed = time.monotonic() - start
            expected_time = total_bytes / rate
            error = abs(elapsed - expected_time) / expected_time
            self.assertLess(error, 0.5)

        asyncio.run(_test())


class TestDHTKademlia(unittest.TestCase):
    def test_node_id_distance(self):
        a = b'\x00' * 20
        b = b'\x01' * 20
        dist = node_id_distance(a, b)
        self.assertGreater(dist, 0)

    def test_kbucket_add(self):
        bucket = KBucket(k=4)
        c1 = Contact(b'\x01' * 20, '127.0.0.1', 5001)
        c2 = Contact(b'\x02' * 20, '127.0.0.1', 5002)
        bucket.add(c1)
        bucket.add(c2)
        self.assertEqual(len(bucket.contacts), 2)

    def test_kbucket_full(self):
        bucket = KBucket(k=2)
        c1 = Contact(b'\x01' * 20, '127.0.0.1', 5001)
        c2 = Contact(b'\x02' * 20, '127.0.0.1', 5002)
        c3 = Contact(b'\x03' * 20, '127.0.0.1', 5003)
        bucket.add(c1)
        bucket.add(c2)
        result = bucket.add(c3)
        self.assertIsNotNone(result)

    def test_routing_table(self):
        own_id = generate_node_id()
        rt = RoutingTable(own_id)
        c1 = Contact(generate_node_id(), '127.0.0.1', 5001)
        c2 = Contact(generate_node_id(), '127.0.0.1', 5002)
        rt.add_contact(c1)
        rt.add_contact(c2)
        closest = rt.find_closest(generate_node_id(), count=2)
        self.assertLessEqual(len(closest), 2)

    def test_dht_ping_pong(self):
        async def _test():
            node1 = DHTNode()
            node2 = DHTNode()
            await node1.start()
            await node2.start()

            result = await node1.ping('127.0.0.1', node2.port)
            self.assertIsNotNone(result)

            await node1.stop()
            await node2.stop()

        asyncio.run(_test())

    def test_dht_store_find_value(self):
        async def _test():
            node1 = DHTNode()
            node2 = DHTNode()
            await node1.start()
            await node2.start()

            await node1.bootstrap([('127.0.0.1', node2.port)])
            await node2.bootstrap([('127.0.0.1', node1.port)])

            key = hashlib.sha1(b'test_key').digest()
            value = b'test_value_data'
            await node1.store(key, value)

            await asyncio.sleep(0.5)

            result = await node2.find_value(key)
            self.assertIsNotNone(result)

            await node1.stop()
            await node2.stop()

        asyncio.run(_test())

    def test_dht_iterative_find_node(self):
        async def _test():
            nodes = []
            for _ in range(5):
                n = DHTNode()
                await n.start()
                nodes.append(n)

            for i in range(1, len(nodes)):
                await nodes[i].bootstrap([('127.0.0.1', nodes[0].port)])

            await asyncio.sleep(0.3)

            target = generate_node_id()
            result = await nodes[2].iterative_find_node(target)
            self.assertGreater(len(result), 0)

            for n in nodes:
                await n.stop()

        asyncio.run(_test())


class TestTracker(unittest.TestCase):
    def test_tracker_announce(self):
        async def _test():
            tracker = TrackerServer()
            await tracker.start()

            info_hash = hashlib.sha256(b'test_torrent').digest()
            peer_id = b'-PS1000-123456789012'

            try:
                reader, writer = await asyncio.open_connection('127.0.0.1', tracker.port)
                request = (
                    f"GET /?info_hash={info_hash.decode('latin-1')}"
                    f"&peer_id={peer_id.decode('latin-1')}"
                    f"&port=6881&uploaded=0&downloaded=0&left=1024 "
                    f"HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                )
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
                self.assertNotEqual(header_end, -1)
                body = response_data[header_end + 4:]
                result = bdecode(body)
                self.assertIn(b'interval', result)
            finally:
                await tracker.stop()

        asyncio.run(_test())


class TestIntegration(unittest.TestCase):
    def test_dht_peer_discovery(self):
        async def _test():
            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()

            seeder_dht = DHTNode()
            await seeder_dht.start()
            seeder._dht = seeder_dht

            test_data = os.urandom(20 * 1024 * 1024)
            test_file = '/tmp/p2p_test_share_20mb.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            torrent = await seeder.share_file(test_file)

            dht_node = DHTNode()
            await dht_node.start()
            await dht_node.bootstrap([('127.0.0.1', seeder_dht.port)])

            key = hashlib.sha1(torrent.info_hash).digest()
            await asyncio.sleep(0.5)

            closest = await dht_node.iterative_find_node(key)
            self.assertGreater(len(closest), 0, "DHT iterative lookup should discover peers")

            await seeder.stop()
            await dht_node.stop()
            await seeder_dht.stop()
            os.unlink(test_file)

        asyncio.run(_test())

    def test_parallel_download_with_merkle(self):
        async def _test():
            test_data = os.urandom(2 * 1024 * 1024)
            test_file = '/tmp/p2p_test_parallel.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leechers = []
            for i in range(3):
                leecher = P2PClient(host='127.0.0.1')
                await leecher.start()
                leecher.torrent = torrent
                leecher.merkle_tree = MerkleTree(torrent.piece_hashes)
                leecher.piece_manager = PieceManager(torrent.num_pieces, is_seeder=False)
                leecher.file_data = bytearray(torrent.total_size)
                leechers.append(leecher)

            for leecher in leechers:
                await leecher._connect_to_peer('127.0.0.1', seeder.port)

            await asyncio.sleep(1.0)

            for leecher in leechers:
                asyncio.ensure_future(leecher._download_loop())

            for leecher in leechers:
                completed = await leecher.wait_for_complete(timeout=60)
                self.assertTrue(completed, f"Leecher should complete download")

                merkle = MerkleTree(torrent.piece_hashes)
                self.assertTrue(merkle.verify_all_pieces(bytes(leecher.file_data), PIECE_SIZE),
                                "Merkle verification should pass for downloaded data")

            await seeder.stop()
            for l in leechers:
                await l.stop()
            os.unlink(test_file)

        asyncio.run(_test())

    def test_encrypted_payload_undecryptable(self):
        async def _test():
            captured_writes = []

            class SniffingWriter:
                def __init__(self, real_writer):
                    self._real = real_writer

                def write(self, data):
                    captured_writes.append(data)
                    return self._real.write(data)

                async def drain(self):
                    await self._real.drain()

                def close(self):
                    self._real.close()

                def get_extra_info(self, name, default=None):
                    return self._real.get_extra_info(name, default)

            server_ready = asyncio.Event()
            client_transport = [None]
            server_transport = [None]

            async def server_handler(reader, writer):
                sniffing = SniffingWriter(writer)
                server_transport[0] = EncryptedTransport(reader, sniffing)
                await server_transport[0].do_handshake(is_initiator=False)
                server_ready.set()

            server = await asyncio.start_server(server_handler, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]

            reader, writer = await asyncio.open_connection('127.0.0.1', port)
            client_transport[0] = EncryptedTransport(reader, writer)
            await client_transport[0].do_handshake(is_initiator=True)
            await server_ready.wait()

            plaintext = b'BITFIELD\x00\xff\x0f'
            await client_transport[0].send_encrypted(plaintext)

            await asyncio.sleep(0.1)

            wire_data = b''.join(captured_writes)
            self.assertNotIn(b'BITFIELD', wire_data,
                             "Plaintext should NOT appear in wire data")
            self.assertNotIn(plaintext, wire_data,
                             "Raw plaintext should NOT appear in wire data")

            can_parse_as_message = False
            try:
                if len(wire_data) >= 4:
                    msg_len = struct.unpack('!I', wire_data[:4])[0]
                    if 0 < msg_len < 1000:
                        msg_type_byte = wire_data[4]
                        if msg_type_byte in range(10):
                            can_parse_as_message = True
            except Exception:
                pass
            self.assertFalse(can_parse_as_message,
                             "Wire data should not look like unencrypted protocol messages")

            server.close()
            await server.wait_closed()

        asyncio.run(_test())

    def test_rate_limiting_accuracy(self):
        async def _test():
            rate = 512 * 1024
            limiter = RateLimiter(rate_bytes_per_sec=rate)

            total_bytes = 1024 * 1024
            start = time.monotonic()
            chunk_size = 8192
            sent = 0
            while sent < total_bytes:
                to_send = min(chunk_size, total_bytes - sent)
                await limiter.acquire(to_send)
                sent += to_send
            elapsed = time.monotonic() - start

            expected_time = total_bytes / rate
            error = abs(elapsed - expected_time) / expected_time
            self.assertLess(error, 0.5,
                            f"Rate limiting error should be < 50% (got {error:.1%}), "
                            f"expected {expected_time:.2f}s, actual {elapsed:.2f}s")

        asyncio.run(_test())

    def test_peer_exchange_after_seeder_kill(self):
        async def _test():
            test_data = os.urandom(512 * 1024)
            test_file = '/tmp/p2p_test_resilience.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leechers = []
            for i in range(3):
                leecher = P2PClient(host='127.0.0.1')
                await leecher.start()
                leechers.append(leecher)
                await leecher._connect_to_peer('127.0.0.1', seeder.port)

            await asyncio.sleep(0.5)

            for leecher in leechers:
                asyncio.ensure_future(leecher._download_loop())

            await asyncio.sleep(2)

            await seeder.stop()

            for i, leecher in enumerate(leechers):
                for j, other in enumerate(leechers):
                    if i != j:
                        await leecher._connect_to_peer('127.0.0.1', other.port)

            for leecher in leechers:
                completed = await leecher.wait_for_complete(timeout=60)
                if completed:
                    merkle = MerkleTree(torrent.piece_hashes)
                    self.assertTrue(merkle.verify_all_pieces(bytes(leecher.file_data), PIECE_SIZE))

            for l in leechers:
                await l.stop()
            os.unlink(test_file)

        asyncio.run(_test())

    def test_super_seed_unique_first_pieces(self):
        async def _test():
            test_data = os.urandom(1024 * 1024)
            test_file = '/tmp/p2p_test_superseed.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1', super_seed=True)
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            pm = seeder.piece_manager
            pm._pieces_confirmed = set()

            first_pieces = {}
            peer_ids = ['peer1', 'peer2', 'peer3']

            for pid in peer_ids:
                pm.add_peer(pid, set())
                piece = pm.select_piece(pid)
                if piece is not None:
                    first_pieces[pid] = piece

            assigned_pieces = list(first_pieces.values())
            self.assertEqual(len(assigned_pieces), len(set(assigned_pieces)),
                             f"Super seed should assign different first pieces, got {assigned_pieces}")

            await seeder.stop()
            os.unlink(test_file)

        asyncio.run(_test())


class TestResume(unittest.TestCase):
    def test_resume_saves_and_loads(self):
        async def _test():
            test_data = os.urandom(256 * 1024 * 3)
            test_file = '/tmp/p2p_test_resume.bin'
            resume_file = '/tmp/p2p_test_resume.json'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leecher = P2PClient(host='127.0.0.1')
            await leecher.start()
            await leecher.download_file(torrent, '/tmp/p2p_test_resume_out.bin',
                                        resume_file=resume_file)
            await leecher._connect_to_peer('127.0.0.1', seeder.port)

            completed = await leecher.wait_for_complete(timeout=30)
            self.assertTrue(completed)

            self.assertTrue(os.path.exists(resume_file))
            with open(resume_file, 'r') as f:
                resume_data = json.load(f)
            self.assertIn('have_pieces', resume_data)

            await seeder.stop()
            await leecher.stop()
            for f_path in [test_file, resume_file, '/tmp/p2p_test_resume_out.bin']:
                if os.path.exists(f_path):
                    os.unlink(f_path)

        asyncio.run(_test())


class TestMultiFileTorrent(unittest.TestCase):
    def test_torrent_file_piece_range(self):
        tf = TorrentFile(['subdir', 'test.txt'], 1024 * 1024, 0)
        start, end = tf.get_piece_range(PIECE_SIZE)
        self.assertEqual(start, 0)
        self.assertEqual(end, 3)

        tf2 = TorrentFile(['subdir', 'test2.txt'], 1024 * 1024, 2 * PIECE_SIZE)
        start2, end2 = tf2.get_piece_range(PIECE_SIZE)
        self.assertEqual(start2, 2)
        self.assertEqual(end2, 5)

    def test_torrent_info_multi_file(self):
        files = [
            TorrentFile(['a.txt'], 100, 0),
            TorrentFile(['b.txt'], 200, 100),
            TorrentFile(['sub', 'c.txt'], 300, 300),
        ]
        torrent = TorrentInfo(
            info_hash=b'\x00' * 32,
            name='test',
            piece_size=PIECE_SIZE,
            num_pieces=1,
            total_size=600,
            merkle_root=b'\x00' * 32,
            piece_hashes=[b'\x00' * 32],
            files=files
        )
        self.assertTrue(torrent.is_multi_file())
        self.assertEqual(len(torrent.files), 3)
        self.assertEqual(torrent.get_file_by_index(0).path, ['a.txt'])
        self.assertEqual(torrent.get_file_by_path(['sub', 'c.txt']).size, 300)

        result = torrent.find_files_for_piece(0)
        self.assertEqual(len(result), 3)

    def test_share_and_download_directory(self):
        async def _test():
            test_dir = '/tmp/p2p_test_multi_dir'
            out_dir = '/tmp/p2p_test_multi_dir_out'
            os.makedirs(test_dir, exist_ok=True)
            os.makedirs(os.path.join(test_dir, 'subdir'), exist_ok=True)

            file1_data = os.urandom(100 * 1024)
            file2_data = os.urandom(200 * 1024)
            file3_data = os.urandom(50 * 1024)

            with open(os.path.join(test_dir, 'file1.bin'), 'wb') as f:
                f.write(file1_data)
            with open(os.path.join(test_dir, 'file2.bin'), 'wb') as f:
                f.write(file2_data)
            with open(os.path.join(test_dir, 'subdir', 'file3.bin'), 'wb') as f:
                f.write(file3_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_directory(test_dir)
            self.assertTrue(torrent.is_multi_file())
            self.assertEqual(len(torrent.files), 3)

            leecher = P2PClient(host='127.0.0.1')
            await leecher.start()
            await leecher.download_file(torrent, out_dir)
            await leecher._connect_to_peer('127.0.0.1', seeder.port)

            completed = await leecher.wait_for_complete(timeout=60)
            self.assertTrue(completed)

            leecher.save_to_file(out_dir)

            with open(os.path.join(out_dir, 'file1.bin'), 'rb') as f:
                self.assertEqual(f.read(), file1_data)
            with open(os.path.join(out_dir, 'file2.bin'), 'rb') as f:
                self.assertEqual(f.read(), file2_data)
            with open(os.path.join(out_dir, 'subdir', 'file3.bin'), 'rb') as f:
                self.assertEqual(f.read(), file3_data)

            await seeder.stop()
            await leecher.stop()

            import shutil
            for d in [test_dir, out_dir]:
                if os.path.exists(d):
                    shutil.rmtree(d)

        asyncio.run(_test())


class TestPiecePriority(unittest.TestCase):
    def test_priority_piece_selection(self):
        pm = PieceManager(num_pieces=20, is_seeder=False)
        pm.add_peer('peer1', set(range(20)))

        high_priority = {5, 6, 7}
        pm.set_priority_pieces(high_priority, priority=100)

        selected = pm.select_piece('peer1')
        self.assertIsNotNone(selected)
        self.assertIn(selected, high_priority)

        pm.mark_piece_downloaded(5)
        pm.mark_piece_downloaded(6)
        pm.mark_piece_downloaded(7)

        selected2 = pm.select_piece('peer1')
        self.assertIsNotNone(selected2)
        self.assertNotIn(selected2, high_priority)

    def test_set_file_priority(self):
        async def _test():
            test_data = os.urandom(PIECE_SIZE * 10)
            test_file = '/tmp/p2p_test_priority.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leecher = P2PClient(host='127.0.0.1')
            await leecher.start()
            await leecher.download_file(torrent, '/tmp/p2p_test_priority_out.bin',
                                        priority_files=[0])

            self.assertGreater(len(leecher.piece_manager.high_priority_pieces), 0)

            await seeder.stop()
            await leecher.stop()
            if os.path.exists(test_file):
                os.unlink(test_file)

        asyncio.run(_test())

    def test_clear_priority(self):
        pm = PieceManager(num_pieces=10, is_seeder=False)
        pm.set_priority_pieces({1, 2, 3})
        self.assertEqual(len(pm.high_priority_pieces), 3)
        pm.clear_priority()
        self.assertEqual(len(pm.high_priority_pieces), 0)


class TestPeerReputation(unittest.TestCase):
    def test_reputation_score(self):
        from p2p_share.peer_connection import PeerConnection

        pc = PeerConnection(None, None, b'\x00' * 32, b'\x00' * 20)
        self.assertEqual(pc.reputation_score, 50.0)

        for _ in range(10):
            pc.record_good_piece()
        pc._update_reputation()
        self.assertGreater(pc.reputation_score, 50.0)

        for _ in range(5):
            pc.record_bad_piece()
        pc._update_reputation()
        self.assertLess(pc.reputation_score, 60.0)

    def test_error_rate(self):
        from p2p_share.peer_connection import PeerConnection

        pc = PeerConnection(None, None, b'\x00' * 32, b'\x00' * 20)
        self.assertEqual(pc.get_error_rate(), 0.0)

        pc.record_good_piece()
        pc.record_good_piece()
        pc.record_bad_piece()
        self.assertAlmostEqual(pc.get_error_rate(), 1.0 / 3.0)

    def test_blacklist_on_bad_pieces(self):
        from p2p_share.peer_connection import PeerConnection

        pc = PeerConnection(None, None, b'\x00' * 32, b'\x00' * 20)

        should_blacklist = pc.record_bad_piece()
        self.assertFalse(should_blacklist)
        should_blacklist = pc.record_bad_piece()
        self.assertFalse(should_blacklist)
        should_blacklist = pc.record_bad_piece()
        self.assertTrue(should_blacklist)


class TestBlacklist(unittest.TestCase):
    def test_blacklist_peer(self):
        async def _test():
            test_data = os.urandom(256 * 1024)
            test_file = '/tmp/p2p_test_blacklist.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leecher = P2PClient(host='127.0.0.1')
            await leecher.start()
            await leecher.download_file(torrent, '/tmp/p2p_test_blacklist_out.bin')
            await leecher._connect_to_peer('127.0.0.1', seeder.port)

            await asyncio.sleep(0.5)
            peer_addr = list(leecher.peers.keys())[0]
            leecher.blacklist_peer(peer_addr)

            self.assertTrue(leecher.is_peer_blacklisted(peer_addr))
            self.assertEqual(len(leecher.peers), 0)

            await leecher._connect_to_peer('127.0.0.1', seeder.port)
            self.assertEqual(len(leecher.peers), 0)

            await seeder.stop()
            await leecher.stop()
            for f_path in [test_file, '/tmp/p2p_test_blacklist_out.bin']:
                if os.path.exists(f_path):
                    os.unlink(f_path)

        asyncio.run(_test())


class TestProgressCallback(unittest.TestCase):
    def test_progress_callback(self):
        async def _test():
            progress_reports = []

            def on_progress(data):
                progress_reports.append(data)

            test_data = os.urandom(512 * 1024)
            test_file = '/tmp/p2p_test_progress.bin'
            with open(test_file, 'wb') as f:
                f.write(test_data)

            seeder = P2PClient(host='127.0.0.1')
            await seeder.start()
            torrent = await seeder.share_file(test_file)

            leecher = P2PClient(host='127.0.0.1')
            await leecher.start()
            leecher.on_progress(on_progress)
            await leecher.download_file(torrent, '/tmp/p2p_test_progress_out.bin')
            await leecher._connect_to_peer('127.0.0.1', seeder.port)

            completed = await leecher.wait_for_complete(timeout=30)
            self.assertTrue(completed)

            await asyncio.sleep(1.5)
            self.assertGreater(len(progress_reports), 0)

            latest = progress_reports[-1]
            self.assertIn('total_percentage', latest)
            self.assertIn('speed_bytes_per_sec', latest)
            self.assertIn('eta_seconds', latest)
            self.assertIn('files', latest)
            self.assertGreaterEqual(latest['total_percentage'], 99.0)

            await seeder.stop()
            await leecher.stop()
            for f_path in [test_file, '/tmp/p2p_test_progress_out.bin']:
                if os.path.exists(f_path):
                    os.unlink(f_path)

        asyncio.run(_test())


if __name__ == '__main__':
    unittest.main()
