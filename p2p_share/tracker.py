import asyncio
import time
import urllib.parse
from typing import Dict, List, Tuple, Optional
from p2p_share.bencode import bencode, bdecode


class TrackerServer:

    def __init__(self, host: str = '127.0.0.1', port: int = 0):
        self.host = host
        self.port = port
        self.torrents: Dict[bytes, Dict] = {}
        self._server = None
        self._running = False

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_request, self.host, self.port
        )
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
        self._running = True

    async def stop(self):
        self._running = False
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    async def _handle_request(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            request_line = await reader.readline()
            if not request_line:
                writer.close()
                return
            request_line = request_line.decode('utf-8').strip()
            parts = request_line.split(' ')
            if len(parts) < 2:
                writer.close()
                return
            method = parts[0]
            path = parts[1]

            headers = {}
            while True:
                line = await reader.readline()
                if line == b'\r\n' or line == b'\n' or not line:
                    break
                if b':' in line:
                    key, val = line.decode('utf-8', errors='ignore').split(':', 1)
                    headers[key.strip().lower()] = val.strip()

            parsed = urllib.parse.urlparse(path)
            params = urllib.parse.parse_qs(parsed.query)

            response = self._handle_tracker_request(params)
            response_bytes = bencode(response)

            writer.write(b'HTTP/1.1 200 OK\r\n')
            writer.write(b'Content-Type: text/plain\r\n')
            writer.write(f'Content-Length: {len(response_bytes)}\r\n'.encode())
            writer.write(b'\r\n')
            writer.write(response_bytes)
            await writer.drain()
        except Exception as e:
            try:
                error_resp = bencode({'failure reason': str(e).encode()})
                writer.write(b'HTTP/1.1 200 OK\r\n')
                writer.write(b'Content-Type: text/plain\r\n')
                writer.write(f'Content-Length: {len(error_resp)}\r\n'.encode())
                writer.write(b'\r\n')
                writer.write(error_resp)
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def _handle_tracker_request(self, params: Dict[str, List[str]]) -> dict:
        info_hash_list = params.get('info_hash', [])
        if not info_hash_list:
            return {'failure reason': b'missing info_hash'}
        info_hash = info_hash_list[0].encode('latin-1')

        peer_id_list = params.get('peer_id', [])
        peer_id = peer_id_list[0] if peer_id_list else ''

        port_list = params.get('port', [])
        port = int(port_list[0]) if port_list else 0

        ip_list = params.get('ip', [])
        ip = ip_list[0] if ip_list else '127.0.0.1'

        event_list = params.get('event', [])
        event = event_list[0] if event_list else ''

        if info_hash not in self.torrents:
            self.torrents[info_hash] = {
                'peers': {},
                'complete': 0,
                'incomplete': 0,
            }

        torrent = self.torrents[info_hash]

        if event == 'stopped':
            torrent['peers'].pop(peer_id, None)
        elif event == 'completed':
            torrent['complete'] += 1
            torrent['peers'][peer_id] = {'ip': ip, 'port': port}
        else:
            torrent['peers'][peer_id] = {'ip': ip, 'port': port}

        torrent['incomplete'] = sum(
            1 for p in torrent['peers'].values()
            if p.get('left', 1) > 0
        )

        peers_list = []
        for pid, info in torrent['peers'].items():
            if pid != peer_id:
                peers_list.append({
                    'peer id': pid.encode('latin-1') if isinstance(pid, str) else pid,
                    'ip': info['ip'].encode() if isinstance(info['ip'], str) else info['ip'],
                    'port': info['port'],
                })

        response = {
            b'interval': 30,
            b'peers': peers_list,
            b'complete': torrent['complete'],
            b'incomplete': max(torrent['incomplete'], len(torrent['peers']) - torrent['complete']),
        }
        return response


async def tracker_announce(tracker_url: str, info_hash: bytes, peer_id: bytes,
                           port: int, uploaded: int = 0, downloaded: int = 0,
                           left: int = 0, event: str = '') -> dict:
    params = {
        'info_hash': info_hash,
        'peer_id': peer_id,
        'port': port,
        'uploaded': uploaded,
        'downloaded': downloaded,
        'left': left,
    }
    if event:
        params['event'] = event

    query = urllib.parse.urlencode({k: v for k, v in params.items()})
    url = f"{tracker_url}?{query}"

    try:
        reader, writer = await asyncio.open_connection(
            tracker_url.split('//')[1].split('/')[0].split(':')[0],
            int(tracker_url.split('//')[1].split('/')[0].split(':')[1]) if ':' in tracker_url.split('//')[1].split('/')[0] else 80
        )
        writer.write(f'GET /?{query} HTTP/1.1\r\nHost: {tracker_url.split("//")[1].split("/")[0]}\r\n\r\n'.encode())
        await writer.drain()

        response_data = b''
        while True:
            chunk = await reader.read(4096)
            if not chunk:
                break
            response_data += chunk

        writer.close()

        header_end = response_data.find(b'\r\n\r\n')
        if header_end == -1:
            header_end = response_data.find(b'\n\n')
            body = response_data[header_end + 2:]
        else:
            body = response_data[header_end + 4:]

        return bdecode(body)
    except Exception as e:
        return {'failure reason': str(e).encode()}
