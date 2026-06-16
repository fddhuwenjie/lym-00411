import hashlib
import random
import time
import asyncio
import struct
from typing import List, Optional, Tuple, Dict, Set


K = 8
ALPHA = 3
ID_BITS = 160
ID_BYTES = ID_BITS // 8


def node_id_distance(a: bytes, b: bytes) -> int:
    val_a = int.from_bytes(a, 'big')
    val_b = int.from_bytes(b, 'big')
    return val_a ^ val_b


def generate_node_id() -> bytes:
    return hashlib.sha1(random.getrandbits(160).to_bytes(20, 'big')).digest()


class Contact:
    def __init__(self, node_id: bytes, ip: str, port: int):
        self.node_id = node_id
        self.ip = ip
        self.port = port
        self.last_seen = time.time()

    def __eq__(self, other):
        return isinstance(other, Contact) and self.node_id == other.node_id

    def __hash__(self):
        return hash(self.node_id)

    def __repr__(self):
        return f"Contact({self.node_id.hex()[:8]}, {self.ip}:{self.port})"


class KBucket:
    def __init__(self, k: int = K):
        self.k = k
        self.contacts: List[Contact] = []

    def add(self, contact: Contact) -> Optional[Contact]:
        for i, c in enumerate(self.contacts):
            if c.node_id == contact.node_id:
                self.contacts.pop(i)
                self.contacts.append(contact)
                return None
        if len(self.contacts) < self.k:
            self.contacts.append(contact)
            return None
        return self.contacts[0]

    def remove(self, node_id: bytes):
        self.contacts = [c for c in self.contacts if c.node_id != node_id]

    def find(self, node_id: bytes) -> Optional[Contact]:
        for c in self.contacts:
            if c.node_id == node_id:
                return c
        return None

    def replace_if_stale(self, old: Contact, new: Contact):
        for i, c in enumerate(self.contacts):
            if c.node_id == old.node_id:
                self.contacts[i] = new
                return
        if len(self.contacts) < self.k:
            self.contacts.append(new)


class RoutingTable:
    def __init__(self, own_id: bytes, k: int = K):
        self.own_id = own_id
        self.k = k
        self.buckets: List[KBucket] = [KBucket(k) for _ in range(ID_BITS + 1)]

    def _bucket_index(self, node_id: bytes) -> int:
        distance = node_id_distance(self.own_id, node_id)
        if distance == 0:
            return 0
        return distance.bit_length() - 1

    def add_contact(self, contact: Contact) -> Optional[Contact]:
        if contact.node_id == self.own_id:
            return None
        bucket_idx = self._bucket_index(contact.node_id)
        return self.buckets[bucket_idx].add(contact)

    def remove_contact(self, node_id: bytes):
        bucket_idx = self._bucket_index(node_id)
        self.buckets[bucket_idx].remove(node_id)

    def find_closest(self, target_id: bytes, count: int = K) -> List[Contact]:
        all_contacts = []
        for bucket in self.buckets:
            all_contacts.extend(bucket.contacts)
        all_contacts.sort(key=lambda c: node_id_distance(c.node_id, target_id))
        return all_contacts[:count]


class DHTProtocol(asyncio.DatagramProtocol):
    PING = 1
    PING_RESPONSE = 2
    STORE = 3
    STORE_RESPONSE = 4
    FIND_NODE = 5
    FIND_NODE_RESPONSE = 6
    FIND_VALUE = 7
    FIND_VALUE_RESPONSE = 8

    def __init__(self, node: 'DHTNode'):
        self.node = node
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Tuple[str, int]):
        asyncio.ensure_future(self._handle_data(data, addr))

    async def _handle_data(self, data: bytes, addr: Tuple[str, int]):
        try:
            if len(data) < 5:
                return
            msg_type = struct.unpack('!B', data[0:1])[0]
            tx_id = data[1:5]
            payload = data[5:]

            if msg_type == self.PING:
                sender_id = payload[:20]
                contact = Contact(sender_id, addr[0], addr[1])
                self.node.routing_table.add_contact(contact)
                response = struct.pack('!B', self.PING_RESPONSE) + tx_id + self.node.node_id
                self.transport.sendto(response, addr)

            elif msg_type == self.PING_RESPONSE:
                sender_id = payload[:20]
                self.node._handle_ping_response(tx_id, sender_id, addr)

            elif msg_type == self.STORE:
                sender_id = payload[:20]
                key = payload[20:40]
                value = payload[40:]
                self.node.storage[key] = value
                contact = Contact(sender_id, addr[0], addr[1])
                self.node.routing_table.add_contact(contact)
                response = struct.pack('!B', self.STORE_RESPONSE) + tx_id + self.node.node_id
                self.transport.sendto(response, addr)

            elif msg_type == self.STORE_RESPONSE:
                sender_id = payload[:20]
                self.node._handle_store_response(tx_id, sender_id)

            elif msg_type == self.FIND_NODE:
                sender_id = payload[:20]
                target = payload[20:40]
                contact = Contact(sender_id, addr[0], addr[1])
                self.node.routing_table.add_contact(contact)
                closest = self.node.routing_table.find_closest(target, K)
                resp_payload = self.node.node_id
                for c in closest:
                    resp_payload += c.node_id + socket_ip_to_bytes(c.ip) + struct.pack('!H', c.port)
                response = struct.pack('!B', self.FIND_NODE_RESPONSE) + tx_id + resp_payload
                self.transport.sendto(response, addr)

            elif msg_type == self.FIND_NODE_RESPONSE:
                sender_id = payload[:20]
                contacts_data = payload[20:]
                contacts = []
                i = 0
                while i + 26 <= len(contacts_data):
                    nid = contacts_data[i:i + 20]
                    ip_bytes = contacts_data[i + 20:i + 24]
                    port = struct.unpack('!H', contacts_data[i + 24:i + 26])[0]
                    ip = '.'.join(str(b) for b in ip_bytes)
                    contacts.append(Contact(nid, ip, port))
                    i += 26
                self.node._handle_find_node_response(tx_id, sender_id, contacts)

            elif msg_type == self.FIND_VALUE:
                sender_id = payload[:20]
                key = payload[20:40]
                contact = Contact(sender_id, addr[0], addr[1])
                self.node.routing_table.add_contact(contact)
                if key in self.node.storage:
                    resp_payload = self.node.node_id + b'\x01' + self.node.storage[key]
                else:
                    closest = self.node.routing_table.find_closest(key, K)
                    resp_payload = self.node.node_id + b'\x00'
                    for c in closest:
                        resp_payload += c.node_id + socket_ip_to_bytes(c.ip) + struct.pack('!H', c.port)
                response = struct.pack('!B', self.FIND_VALUE_RESPONSE) + tx_id + resp_payload
                self.transport.sendto(response, addr)

            elif msg_type == self.FIND_VALUE_RESPONSE:
                sender_id = payload[:20]
                found = payload[20:21] == b'\x01'
                if found:
                    value = payload[21:]
                    self.node._handle_find_value_response(tx_id, sender_id, True, value, [])
                else:
                    contacts_data = payload[21:]
                    contacts = []
                    i = 0
                    while i + 26 <= len(contacts_data):
                        nid = contacts_data[i:i + 20]
                        ip_bytes = contacts_data[i + 20:i + 24]
                        port = struct.unpack('!H', contacts_data[i + 24:i + 26])[0]
                        ip = '.'.join(str(b) for b in ip_bytes)
                        contacts.append(Contact(nid, ip, port))
                        i += 26
                    self.node._handle_find_value_response(tx_id, sender_id, False, None, contacts)
        except Exception:
            pass

    def error_received(self, exc):
        pass


def socket_ip_to_bytes(ip: str) -> bytes:
    parts = ip.split('.')
    return bytes(int(p) for p in parts)


class DHTNode:
    def __init__(self, node_id: Optional[bytes] = None, ip: str = '0.0.0.0', port: int = 0):
        self.node_id = node_id or generate_node_id()
        self.ip = ip
        self.port = port
        self.routing_table = RoutingTable(self.node_id)
        self.storage: Dict[bytes, bytes] = {}
        self._pending: Dict[bytes, asyncio.Future] = {}
        self._protocol: Optional[DHTProtocol] = None
        self._transport = None
        self._running = False

    async def start(self, port: int = 0):
        loop = asyncio.get_event_loop()
        self._transport, self._protocol = await loop.create_datagram_endpoint(
            lambda: DHTProtocol(self),
            local_addr=(self.ip, port)
        )
        sock = self._transport.get_extra_info('socket')
        self.port = sock.getsockname()[1]
        self._running = True

    async def stop(self):
        self._running = False
        if self._transport:
            self._transport.close()

    async def bootstrap(self, bootstrap_nodes: List[Tuple[str, int]]):
        for ip, port in bootstrap_nodes:
            tx_id = self._new_tx_id()
            future = asyncio.get_event_loop().create_future()
            self._pending[tx_id] = future
            msg = struct.pack('!B', DHTProtocol.PING) + tx_id + self.node_id
            self._transport.sendto(msg, (ip, port))
            try:
                await asyncio.wait_for(future, timeout=5.0)
            except (asyncio.TimeoutError, Exception):
                pass
            self._pending.pop(tx_id, None)
        for _ in range(3):
            await self._iterative_find_self()

    async def _iterative_find_self(self):
        target = self.node_id
        closest = self.routing_table.find_closest(target, ALPHA)
        if not closest:
            return
        contacted: Set[bytes] = set()
        while True:
            to_query = [c for c in closest if c.node_id not in contacted][:ALPHA]
            if not to_query:
                break
            tasks = []
            for c in to_query:
                contacted.add(c.node_id)
                tasks.append(self._send_find_node(c, target))
            results = await asyncio.gather(*tasks, return_exceptions=True)
            new_closest = self.routing_table.find_closest(target, K)
            if set(c.node_id for c in new_closest) == set(c.node_id for c in closest):
                break
            closest = new_closest

    async def _send_find_node(self, contact: Contact, target: bytes) -> List[Contact]:
        tx_id = self._new_tx_id()
        future = asyncio.get_event_loop().create_future()
        self._pending[tx_id] = future
        msg = struct.pack('!B', DHTProtocol.FIND_NODE) + tx_id + self.node_id + target
        try:
            self._transport.sendto(msg, (contact.ip, contact.port))
            result = await asyncio.wait_for(future, timeout=3.0)
            return result if isinstance(result, list) else []
        except (asyncio.TimeoutError, Exception):
            self.routing_table.remove_contact(contact.node_id)
            return []
        finally:
            self._pending.pop(tx_id, None)

    async def ping(self, ip: str, port: int) -> Optional[bytes]:
        tx_id = self._new_tx_id()
        future = asyncio.get_event_loop().create_future()
        self._pending[tx_id] = future
        msg = struct.pack('!B', DHTProtocol.PING) + tx_id + self.node_id
        self._transport.sendto(msg, (ip, port))
        try:
            result = await asyncio.wait_for(future, timeout=5.0)
            return result
        except (asyncio.TimeoutError, Exception):
            return None
        finally:
            self._pending.pop(tx_id, None)

    async def store(self, key: bytes, value: bytes):
        self.storage[key] = value
        closest = self.routing_table.find_closest(key, K)
        tasks = []
        for c in closest:
            tasks.append(self._send_store(c, key, value))
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _send_store(self, contact: Contact, key: bytes, value: bytes) -> bool:
        tx_id = self._new_tx_id()
        future = asyncio.get_event_loop().create_future()
        self._pending[tx_id] = future
        msg = struct.pack('!B', DHTProtocol.STORE) + tx_id + self.node_id + key + value
        try:
            self._transport.sendto(msg, (contact.ip, contact.port))
            result = await asyncio.wait_for(future, timeout=5.0)
            return True
        except (asyncio.TimeoutError, Exception):
            return False
        finally:
            self._pending.pop(tx_id, None)

    async def find_value(self, key: bytes) -> Optional[bytes]:
        if key in self.storage:
            return self.storage[key]
        closest = self.routing_table.find_closest(key, K)
        contacted: Set[bytes] = set()
        best_contacts = list(closest)
        while True:
            to_query = [c for c in best_contacts if c.node_id not in contacted][:ALPHA]
            if not to_query:
                return None
            tasks = []
            for c in to_query:
                contacted.add(c.node_id)
                tasks.append(self._send_find_value(c, key))
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for r in results:
                if isinstance(r, tuple) and r[0] is True:
                    return r[1]
            new_closest = self.routing_table.find_closest(key, K)
            if set(c.node_id for c in new_closest) == set(c.node_id for c in best_contacts):
                break
            best_contacts = new_closest
        return None

    async def _send_find_value(self, contact: Contact, key: bytes):
        tx_id = self._new_tx_id()
        future = asyncio.get_event_loop().create_future()
        self._pending[tx_id] = future
        msg = struct.pack('!B', DHTProtocol.FIND_VALUE) + tx_id + self.node_id + key
        try:
            self._transport.sendto(msg, (contact.ip, contact.port))
            result = await asyncio.wait_for(future, timeout=3.0)
            return result
        except (asyncio.TimeoutError, Exception):
            self.routing_table.remove_contact(contact.node_id)
            return (False, None, [])
        finally:
            self._pending.pop(tx_id, None)

    async def iterative_find_node(self, target: bytes) -> List[Contact]:
        closest = self.routing_table.find_closest(target, K)
        contacted: Set[bytes] = set()
        best = list(closest)
        while True:
            to_query = [c for c in best if c.node_id not in contacted][:ALPHA]
            if not to_query:
                break
            tasks = []
            for c in to_query:
                contacted.add(c.node_id)
                tasks.append(self._send_find_node(c, target))
            results = await asyncio.gather(*tasks, return_exceptions=True)
            new_best = self.routing_table.find_closest(target, K)
            if set(c.node_id for c in new_best) == set(c.node_id for c in best):
                break
            best = new_best
        return best

    def _new_tx_id(self) -> bytes:
        return random.getrandbits(32).to_bytes(4, 'big')

    def _handle_ping_response(self, tx_id: bytes, sender_id: bytes, addr: Tuple[str, int]):
        contact = Contact(sender_id, addr[0], addr[1])
        self.routing_table.add_contact(contact)
        if tx_id in self._pending:
            future = self._pending[tx_id]
            if not future.done():
                future.set_result(sender_id)

    def _handle_store_response(self, tx_id: bytes, sender_id: bytes):
        if tx_id in self._pending:
            future = self._pending[tx_id]
            if not future.done():
                future.set_result(True)

    def _handle_find_node_response(self, tx_id: bytes, sender_id: bytes, contacts: List[Contact]):
        for c in contacts:
            self.routing_table.add_contact(c)
        if tx_id in self._pending:
            future = self._pending[tx_id]
            if not future.done():
                future.set_result(contacts)

    def _handle_find_value_response(self, tx_id: bytes, sender_id: bytes,
                                     found: bool, value: Optional[bytes],
                                     contacts: List[Contact]):
        for c in contacts:
            self.routing_table.add_contact(c)
        if tx_id in self._pending:
            future = self._pending[tx_id]
            if not future.done():
                future.set_result((found, value, contacts))
