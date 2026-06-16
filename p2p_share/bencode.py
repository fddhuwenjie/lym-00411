import struct


class BencodeEncoder:

    @staticmethod
    def encode(data) -> bytes:
        if isinstance(data, int):
            return b'i' + str(data).encode() + b'e'
        elif isinstance(data, bytes):
            return str(len(data)).encode() + b':' + data
        elif isinstance(data, str):
            encoded = data.encode('utf-8')
            return str(len(encoded)).encode() + b':' + encoded
        elif isinstance(data, list):
            return b'l' + b''.join(BencodeEncoder.encode(item) for item in data) + b'e'
        elif isinstance(data, dict):
            items = sorted(data.items(), key=lambda x: x[0] if isinstance(x[0], bytes) else x[0].encode('utf-8'))
            return b'd' + b''.join(
                BencodeEncoder.encode(k) + BencodeEncoder.encode(v) for k, v in items
            ) + b'e'
        elif isinstance(data, bool):
            return BencodeEncoder.encode(1 if data else 0)
        else:
            raise ValueError(f"Cannot bencode type {type(data)}")


class BencodeDecoder:

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def decode(self):
        if self.pos >= len(self.data):
            raise ValueError("Unexpected end of data")
        ch = self.data[self.pos:self.pos + 1]
        if ch == b'i':
            return self._decode_int()
        elif ch == b'l':
            return self._decode_list()
        elif ch == b'd':
            return self._decode_dict()
        elif ch in (b'0', b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9'):
            return self._decode_string()
        else:
            raise ValueError(f"Invalid bencode character at pos {self.pos}: {ch}")

    def _decode_int(self):
        self.pos += 1
        end = self.data.index(b'e', self.pos)
        value = int(self.data[self.pos:end])
        self.pos = end + 1
        return value

    def _decode_string(self):
        colon = self.data.index(b':', self.pos)
        length = int(self.data[self.pos:colon])
        self.pos = colon + 1
        value = self.data[self.pos:self.pos + length]
        self.pos += length
        return value

    def _decode_list(self):
        self.pos += 1
        result = []
        while self.data[self.pos:self.pos + 1] != b'e':
            result.append(self.decode())
        self.pos += 1
        return result

    def _decode_dict(self):
        self.pos += 1
        result = {}
        while self.data[self.pos:self.pos + 1] != b'e':
            key = self.decode()
            value = self.decode()
            result[key] = value
        self.pos += 1
        return result


def bencode(data) -> bytes:
    return BencodeEncoder.encode(data)


def bdecode(data: bytes):
    decoder = BencodeDecoder(data)
    result = decoder.decode()
    return result
