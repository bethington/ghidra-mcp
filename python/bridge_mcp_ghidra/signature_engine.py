#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FLIRT-style function signature engine.

A signature is a short byte pattern at the start of a function (optionally
with a ``x``/``?`` mask) plus the identifying name and library. Matching is
two-stage like IDA FLIRT:

1. a CRC16 (CRC-16/ARC) of the first 32 bytes pre-filters candidates
2. candidates are verified byte by byte against the pattern and mask

A CRC32 of the first 64 bytes is stored as an extra fingerprint. Signature
libraries export to JSON and can be saved to a :class:`NetnodeStore` blob.

This is pattern matching on bytes: it does not read a program database and
does not rename anything by itself.
"""
import json
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple


def _build_crc16_table() -> List[int]:
    table = []
    for index in range(256):
        crc = index
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xA001
            else:
                crc >>= 1
        table.append(crc)
    return table


_CRC16_TABLE = _build_crc16_table()


def crc16(data: bytes) -> int:
    """CRC-16/ARC of ``data`` (check value for ``b"123456789"`` is 0xBB3D)."""
    crc = 0
    for byte in data:
        crc = (crc >> 8) ^ _CRC16_TABLE[(crc ^ byte) & 0xFF]
    return crc


def crc32(data: bytes) -> int:
    """CRC-32 (IEEE) of ``data``."""
    return zlib.crc32(data) & 0xFFFFFFFF


class Signature:
    """One function signature: pattern bytes, optional mask, name and library."""

    __slots__ = ("crc", "crc_full", "name", "library", "version",
                 "pattern", "mask", "size", "info")

    def __init__(self, name: str, library: str = "unknown",
                 version: str = "", pattern: Optional[bytes] = None,
                 mask: Optional[str] = None):
        self.name = name
        self.library = library
        self.version = version
        self.pattern = bytes(pattern) if pattern else None
        self.mask = mask
        self.size = len(self.pattern) if self.pattern else 0
        self.info: Dict[str, Any] = {}
        self.crc = crc16(self.pattern[:32]) if self.pattern else 0
        self.crc_full = crc32(self.pattern[:64]) if self.pattern else 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "crc": self.crc,
            "crc_full": self.crc_full,
            "name": self.name,
            "library": self.library,
            "version": self.version,
            "size": self.size,
            "pattern": self.pattern.hex() if self.pattern else None,
            "mask": self.mask,
            "info": self.info,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Signature":
        signature = cls(
            name=data["name"],
            library=data.get("library", "unknown"),
            version=data.get("version", ""),
            pattern=bytes.fromhex(data["pattern"]) if data.get("pattern") else None,
            mask=data.get("mask"),
        )
        signature.info = data.get("info", {}) or {}
        return signature

    def __repr__(self) -> str:
        return f"<Signature {self.name} crc=0x{self.crc:04X} lib={self.library}>"


class SignatureLibrary:
    """A named set of signatures indexed by CRC16."""

    def __init__(self, name: str = "default"):
        self.name = name
        # (prefix length, crc16 of that prefix) -> signatures
        self._buckets: Dict[Tuple[int, int], List[Signature]] = {}
        self._prefix_lengths: Set[int] = set()
        self._masked: List[Signature] = []
        self._stats = {"total": 0, "match_attempts": 0, "match_hits": 0}

    @property
    def total(self) -> int:
        return self._stats["total"]

    def add(self, signature: Signature) -> None:
        if not signature.pattern:
            self._stats["total"] += 1
            return
        if signature.mask:
            self._masked.append(signature)
        else:
            length = min(len(signature.pattern), 32)
            self._buckets.setdefault((length, crc16(signature.pattern[:length])), []).append(signature)
            self._prefix_lengths.add(length)
        self._stats["total"] += 1

    def add_batch(self, signatures: List[Signature]) -> None:
        for signature in signatures:
            self.add(signature)

    def all_signatures(self) -> List[Signature]:
        """Every signature in the library."""
        signatures = [
            signature
            for bucket in self._buckets.values()
            for signature in bucket
        ]
        signatures.extend(self._masked)
        return signatures

    @staticmethod
    def _score(data: bytes, pattern: bytes, mask: Optional[str]) -> Optional[float]:
        """Fraction of compared bytes that match, or ``None`` when unverifiable.

        A pattern longer than the available data can only be judged when a
        full 32-byte head is available; the shared prefix is compared then.
        """
        if not pattern:
            return None
        if len(pattern) > len(data) and len(data) < 32:
            return None
        length = min(len(pattern), len(data))
        required = 0
        matched = 0
        for index in range(length):
            marker = mask[index] if mask and index < len(mask) else "x"
            if marker == "?":
                continue
            required += 1
            if data[index] == pattern[index]:
                matched += 1
        if required == 0:
            return 1.0
        return matched / required

    def match(self, head32: bytes, head64: Optional[bytes] = None,
              min_confidence: float = 0.6) -> Optional[Signature]:
        """Return the best candidate for a function head, or ``None``."""
        self._stats["match_attempts"] += 1
        probe = head64 if head64 else head32
        if not probe:
            return None

        candidates: List[Signature] = []
        for length in sorted(self._prefix_lengths):
            if len(probe) < length:
                continue
            candidates.extend(self._buckets.get((length, crc16(probe[:length])), []))
        candidates.extend(self._masked)
        if not candidates:
            return None

        best = None
        best_score = -1.0
        for signature in candidates:
            score = self._score(probe, signature.pattern, signature.mask)
            if score is None:
                continue
            # CRC32 is an exact fingerprint when the compared spans are equal.
            if len(probe) == len(signature.pattern) and crc32(probe) == signature.crc_full:
                score = 1.0
            if score > best_score:
                best_score = score
                best = signature

        if best is not None and best_score >= min_confidence:
            self._stats["match_hits"] += 1
            return best
        return None

    def match_batch(self, functions: List[dict]) -> List[dict]:
        """Match ``[{"name", "address", "head32", "head64"}]`` entries."""
        results = []
        for function in functions:
            signature = self.match(function.get("head32", b""), function.get("head64"))
            if signature:
                results.append({
                    "func_name": function.get("name", ""),
                    "address": function.get("address", ""),
                    "signature": signature,
                    "library": signature.library,
                    "matched_name": signature.name,
                })
        return results

    def get_stats(self) -> Dict[str, Any]:
        attempts = self._stats["match_attempts"]
        return {
            "name": self.name,
            "total_signatures": self._stats["total"],
            "unique_crcs": len(self._buckets),
            "match_attempts": attempts,
            "match_hits": self._stats["match_hits"],
            "hit_rate": f"{self._stats['match_hits'] / max(attempts, 1):.1%}",
        }

    def export_json(self) -> str:
        signatures = [signature.to_dict() for signature in self.all_signatures()]
        return json.dumps({
            "library": self.name,
            "total": len(signatures),
            "signatures": signatures,
        }, indent=2, ensure_ascii=False)

    @classmethod
    def import_json(cls, text: str) -> "SignatureLibrary":
        data = json.loads(text)
        library = cls(name=data.get("library", "imported"))
        for entry in data.get("signatures", []):
            library.add(Signature.from_dict(entry))
        return library


class SignatureEngine:
    """Library manager, builtin rules, Ghidra-export adapters and persistence."""

    def __init__(self, store: Optional[Any] = None):
        self._libraries: Dict[str, SignatureLibrary] = {}
        self._store = store
        self._stats = {
            "total_libraries": 0,
            "total_signatures": 0,
            "total_scans": 0,
            "total_matches": 0,
        }

    # -- library management ------------------------------------------------

    def add_library(self, library: SignatureLibrary) -> None:
        self._libraries[library.name] = library
        self._refresh_stats()

    def get_library(self, name: str) -> Optional[SignatureLibrary]:
        return self._libraries.get(name)

    def list_libraries(self) -> List[str]:
        return sorted(self._libraries.keys())

    def _refresh_stats(self) -> None:
        self._stats["total_libraries"] = len(self._libraries)
        self._stats["total_signatures"] = sum(lib.total for lib in self._libraries.values())

    # -- builtin rules -----------------------------------------------------

    def add_builtin_rules(self) -> SignatureLibrary:
        """Create and register the builtin pattern library."""
        library = SignatureLibrary("builtin_patterns")
        for name, pattern in _RUST_PATTERNS.items():
            signature = Signature(name, library="rust_std", pattern=pattern)
            signature.info["source"] = "builtin_rust"
            library.add(signature)
        for name, pattern in _TOKIO_PATTERNS.items():
            signature = Signature(name, library="tokio", pattern=pattern)
            signature.info["source"] = "builtin_tokio"
            library.add(signature)
        for name, pattern in _MSVC_PATTERNS.items():
            signature = Signature(name, library="msvcrt", pattern=pattern)
            signature.info["source"] = "builtin_msvc"
            library.add(signature)
        for name, pattern in _CPP_PATTERNS.items():
            signature = Signature(name, library="msvc_cpp", pattern=pattern)
            signature.info["source"] = "builtin_cpp"
            library.add(signature)
        self.add_library(library)
        return library

    # -- persistence -------------------------------------------------------

    def save_to_store(self, lib_name: str) -> bool:
        """Save a library to the NetnodeStore blob ``sig_lib:<name>``."""
        if not self._store:
            return False
        library = self._libraries.get(lib_name)
        if not library:
            return False
        self._store.set_blob(f"sig_lib:{lib_name}", library.export_json().encode("utf-8"))
        return True

    def load_from_store(self, lib_name: str) -> Optional[SignatureLibrary]:
        """Load a library from the NetnodeStore blob ``sig_lib:<name>``."""
        if not self._store:
            return None
        blob = self._store.get_blob(f"sig_lib:{lib_name}")
        if not blob:
            return None
        library = SignatureLibrary.import_json(blob.decode("utf-8"))
        self.add_library(library)
        return library

    # -- scanning ----------------------------------------------------------

    def scan(self, functions: List[dict]) -> List[dict]:
        """Match functions against every library; first match wins."""
        self._stats["total_scans"] += 1
        matches = []
        for function in functions:
            head32 = function.get("head32", b"")
            head64 = function.get("head64")
            for lib_name, library in self._libraries.items():
                signature = library.match(head32, head64)
                if signature:
                    matches.append({
                        "func_name": function.get("name", ""),
                        "address": function.get("address", ""),
                        "signature": signature,
                        "library": lib_name,
                        "matched_name": signature.name,
                    })
                    self._stats["total_matches"] += 1
                    break
        return matches

    def scan_single(self, name: str, address: str, head32: bytes,
                    head64: Optional[bytes] = None) -> Optional[dict]:
        matches = self.scan([{
            "name": name,
            "address": address,
            "head32": head32,
            "head64": head64,
        }])
        return matches[0] if matches else None

    def prepare_ghidra_scan(self, functions_data: List[dict]) -> List[dict]:
        """Convert ``[{"name", "address", "bytes"}]`` entries for :meth:`scan`.

        ``bytes`` may be a hex string (spaces allowed) or raw bytes. Entries
        with undecodable hex are skipped.
        """
        result = []
        if not isinstance(functions_data, list):
            return result
        for function in functions_data:
            if not isinstance(function, dict):
                continue
            raw = function.get("bytes", "")
            if isinstance(raw, str):
                try:
                    raw = bytes.fromhex(raw.replace(" ", "").replace("\n", ""))
                except ValueError:
                    continue
            elif not isinstance(raw, (bytes, bytearray)):
                continue
            raw = bytes(raw)
            result.append({
                "name": function.get("name", "unknown"),
                "address": function.get("address", ""),
                "head32": raw[:32],
                "head64": raw[:64],
            })
        return result

    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            "libraries": {name: lib.get_stats() for name, lib in self._libraries.items()},
            "hit_rate": f"{self._stats['total_matches'] / max(self._stats['total_scans'], 1):.1%}",
        }


# -- builtin pattern tables ------------------------------------------------

_RUST_PATTERNS = {
    "core::panicking::panic": b"\x48\x83\xec\x28\xe8",
    "core::panicking::panic_fmt": b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x30",
    "core::result::unwrap_failed": b"\x48\x83\xec\x28\x48\x8b\x05",
    "std::sys::windows::alloc::System::alloc": b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20",
    "std::rt::lang_start": b"\x48\x83\xec\x38\x48\x8b\x05",
    "std::rt::lang_start_internal": b"\x55\x57\x41\x54\x41\x55\x41\x56",
    "core::ptr::drop_in_place": b"\x48\x83\xec\x28\xe8",
    "alloc::alloc::alloc": b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20\x48\x8b\xd9",
}

_TOKIO_PATTERNS = {
    "tokio::runtime::Runtime::block_on": b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20\x48\x8b\xd9\xe8",
    "tokio::runtime::Runtime::new": b"\x48\x83\xec\x28\xe8",
    "tokio::spawn": b"\x48\x89\x5c\x24\x08\x57\x48\x83\xec\x20",
}

_MSVC_PATTERNS = {
    "memset": b"\x48\x83\xec\x28\x48\x85\xd2\x74",
    "memcpy": b"\x48\x83\xec\x28\x48\x85\xd2\x74",
    "memmove": b"\x48\x83\xec\x28\x4c\x8b\xdc",
    "strlen": b"\x48\x83\xec\x28\x48\x85\xc9\x74",
    "malloc": b"\x48\x83\xec\x28\x65\x48\x8b\x04\x25",
    "free": b"\x48\x83\xec\x28\x48\x85\xc9\x74",
    "calloc": b"\x48\x83\xec\x28\x45\x33\xc0",
    "realloc": b"\x48\x83\xec\x28\x48\x85\xd2\x74",
    "printf": b"\x48\x83\xec\x28\x48\x8b\xc2",
    "sprintf": b"\x48\x89\x5c\x24\x08\x48\x89\x74\x24\x10",
    "fopen": b"\x48\x83\xec\x28\x48\x85\xd2\x74",
    "fread": b"\x48\x83\xec\x28\x45\x85\xc0",
    "fwrite": b"\x48\x83\xec\x28\x4d\x85\xc0",
    "qsort": b"\x48\x83\xec\x28\x4c\x8b\xdc",
    "bsearch": b"\x48\x83\xec\x28\x48\x85\xd2\x74",
}

_CPP_PATTERNS = {
    "__CxxFrameHandler3": b"\x48\x89\x5c\x24\x10\x48\x89\x74\x24\x18\x57",
    "_CxxThrowException": b"\x48\x83\xec\x28\x48\x8b\x05",
    "__CxxCallUnwindDtor": b"\x48\x83\xec\x28\x48\x8b\x01",
    "_CxxFrameHandler": b"\x48\x89\x5c\x24\x10\x48\x89\x74\x24\x18",
}


# -- Ghidra export helpers -------------------------------------------------


def signature_from_ghidra_function(func_info: dict) -> Optional[Signature]:
    """Build a signature from a Ghidra function dict with a ``bytes`` hex field."""
    if not isinstance(func_info, dict):
        return None
    raw = func_info.get("bytes", "")
    if isinstance(raw, str):
        if not raw.strip():
            return None
        try:
            raw = bytes.fromhex(raw.replace(" ", "").replace("\n", ""))
        except ValueError:
            return None
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return None
    name = func_info.get("name", func_info.get("function_name", "unknown"))
    signature = Signature(name, library="ghidra_export", pattern=bytes(raw))
    signature.info["address"] = func_info.get("address", "")
    signature.info["size"] = func_info.get("size", len(raw))
    return signature


def batch_generate_signatures(functions: List[dict],
                              library_name: str = "ghidra_export") -> SignatureLibrary:
    """Create a signature library from a batch of Ghidra function dicts."""
    library = SignatureLibrary(library_name)
    for function in functions if isinstance(functions, list) else []:
        signature = signature_from_ghidra_function(function)
        if signature:
            library.add(signature)
    return library
