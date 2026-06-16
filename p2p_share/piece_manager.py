import time
import random
from typing import Dict, List, Optional, Set, Tuple
from collections import defaultdict


class PieceManager:
    PIECE_SIZE = 256 * 1024

    def __init__(self, num_pieces: int, is_seeder: bool = False,
                 super_seed_mode: bool = False):
        self.num_pieces = num_pieces
        self.is_seeder = is_seeder
        self.super_seed_mode = super_seed_mode and is_seeder

        self.have_pieces: Set[int] = set() if not is_seeder else set(range(num_pieces))
        self.requested_pieces: Dict[int, Set[str]] = defaultdict(set)
        self.peer_bitfields: Dict[str, Set[int]] = {}

        self.endgame_active = False
        self.endgame_threshold = 5
        self.missing_pieces: Set[int] = set() if is_seeder else set(range(num_pieces))

        self._super_seed_assigned: Dict[str, int] = {}
        self._super_seed_next_piece = 0

        self.high_priority_pieces: Set[int] = set()
        self.priority_order: Dict[int, int] = {}

    def set_priority_pieces(self, pieces: Set[int], priority: int = 100):
        self.high_priority_pieces = pieces
        for p in pieces:
            self.priority_order[p] = priority

    def clear_priority(self):
        self.high_priority_pieces.clear()
        self.priority_order.clear()

    def add_peer(self, peer_id: str, bitfield: Set[int]):
        self.peer_bitfields[peer_id] = bitfield

    def remove_peer(self, peer_id: str):
        self.peer_bitfields.pop(peer_id, None)
        self._super_seed_assigned.pop(peer_id, None)

    def update_peer_have(self, peer_id: str, piece_index: int):
        if peer_id not in self.peer_bitfields:
            self.peer_bitfields[peer_id] = set()
        self.peer_bitfields[peer_id].add(piece_index)

    def mark_piece_downloaded(self, piece_index: int):
        self.have_pieces.add(piece_index)
        self.missing_pieces.discard(piece_index)
        self.high_priority_pieces.discard(piece_index)
        self.priority_order.pop(piece_index, None)
        for peer_id in list(self.requested_pieces.keys()):
            self.requested_pieces[piece_index].discard(peer_id)
        if not self.missing_pieces:
            self.endgame_active = False

    def select_piece(self, peer_id: str) -> Optional[int]:
        if self.is_seeder:
            return None

        if self.super_seed_mode:
            return self._super_seed_select(peer_id)

        if not self.missing_pieces:
            return None

        remaining = len(self.missing_pieces)
        if remaining <= self.endgame_threshold and not self.endgame_active:
            self.endgame_active = True

        if self.endgame_active:
            return self._endgame_select(peer_id)

        priority_piece = self._priority_select(peer_id)
        if priority_piece is not None:
            return priority_piece

        return self._rarest_first_select(peer_id)

    def _priority_select(self, peer_id: str) -> Optional[int]:
        peer_has = self.peer_bitfields.get(peer_id, set())
        available_high = (self.high_priority_pieces & peer_has) - self.have_pieces
        if not available_high:
            return None

        unrequested = available_high - {
            p for p in available_high if self.requested_pieces.get(p) and len(self.requested_pieces[p]) > 0
        }

        candidates = unrequested if unrequested else available_high
        if not candidates:
            return None

        sorted_candidates = sorted(candidates, key=lambda p: self.priority_order.get(p, 0), reverse=True)
        selected = sorted_candidates[0]
        self.requested_pieces[selected].add(peer_id)
        return selected

    def _rarest_first_select(self, peer_id: str) -> Optional[int]:
        peer_has = self.peer_bitfields.get(peer_id, set())
        available = peer_has - self.have_pieces - self.high_priority_pieces
        if not available:
            return None

        unrequested = available - {
            p for p in available if self.requested_pieces.get(p) and len(self.requested_pieces[p]) > 0
        }

        candidates = unrequested if unrequested else available

        piece_rarity = {}
        for piece in candidates:
            count = sum(
                1 for pid, bf in self.peer_bitfields.items()
                if piece in bf
            )
            piece_rarity[piece] = count

        if not piece_rarity:
            return None

        min_rarity = min(piece_rarity.values())
        rarest = [p for p, c in piece_rarity.items() if c == min_rarity]
        selected = random.choice(rarest)
        self.requested_pieces[selected].add(peer_id)
        return selected

    def _endgame_select(self, peer_id: str) -> Optional[int]:
        peer_has = self.peer_bitfields.get(peer_id, set())
        needed = self.missing_pieces & peer_has
        if not needed:
            return None

        high_needed = needed & self.high_priority_pieces
        if high_needed:
            selected = random.choice(list(high_needed))
        else:
            selected = random.choice(list(needed))
        self.requested_pieces[selected].add(peer_id)
        return selected

    def _super_seed_select(self, peer_id: str) -> Optional[int]:
        if peer_id in self._super_seed_assigned:
            prev_piece = self._super_seed_assigned[peer_id]
            if prev_piece not in self.have_pieces or prev_piece not in self._pieces_confirmed:
                return prev_piece

        assigned_pieces = set(self._super_seed_assigned.values())
        available_pieces = set(range(self.num_pieces)) - assigned_pieces

        if not available_pieces:
            for i in range(self.num_pieces):
                if i not in self._pieces_confirmed:
                    available_pieces.add(i)

        if not available_pieces:
            return None

        sorted_available = sorted(available_pieces,
                                  key=lambda p: sum(1 for bf in self.peer_bitfields.values() if p in bf))
        selected = sorted_available[0] if sorted_available else None

        if selected is not None:
            self._super_seed_assigned[peer_id] = selected
        return selected

    def super_seed_confirm_piece(self, piece_index: int):
        if not hasattr(self, '_pieces_confirmed'):
            self._pieces_confirmed: Set[int] = set()
        self._pieces_confirmed.add(piece_index)

    def get_download_progress(self) -> float:
        if self.num_pieces == 0:
            return 1.0
        return len(self.have_pieces) / self.num_pieces

    def is_complete(self) -> bool:
        return len(self.have_pieces) == self.num_pieces

    def cancel_request(self, peer_id: str, piece_index: int):
        if piece_index in self.requested_pieces:
            self.requested_pieces[piece_index].discard(peer_id)

    def get_pieces_for_byte_range(self, start_byte: int, end_byte: int, piece_size: int) -> Set[int]:
        start_piece = start_byte // piece_size
        end_piece = (end_byte + piece_size - 1) // piece_size
        return set(range(start_piece, min(end_piece, self.num_pieces)))
