"""테스트용 최소 CFB(OLE 복합문서) 작성기.

``.doc``/``.xls``/``.ppt``/``.msg`` 파서를 실제로 검증하려면 OLE 컨테이너를
만들어야 하는데 ``olefile`` 은 읽기 전용이다. 그래서 픽스처 생성용으로
필요한 만큼만 구현한다 — 스토리지 계층 없이 루트 밑 평면 스트림, 레드-블랙
트리는 오른쪽 형제로 이어붙인 축퇴 형태.

이 모듈은 *테스트 인프라* 다. 실제 파일을 구할 수 없는 환경에서 파서를
검증하려면 명세대로 만든 입력이 필요하다.
"""
from __future__ import annotations

import struct

SECTOR_SIZE = 512
MINI_SECTOR_SIZE = 64
MINI_CUTOFF = 4096
ENTRIES_PER_SECTOR = SECTOR_SIZE // 4          # FAT 엔트리
DIR_ENTRIES_PER_SECTOR = SECTOR_SIZE // 128

FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD

_SIGNATURE = bytes.fromhex("d0cf11e0a1b11ae1")


def _pad(data: bytes, size: int) -> bytes:
    remainder = len(data) % size
    return data if remainder == 0 else data + b"\x00" * (size - remainder)


def _dir_entry(
    name: str,
    entry_type: int,
    *,
    left: int = FREESECT,
    right: int = FREESECT,
    child: int = FREESECT,
    start: int = ENDOFCHAIN,
    size: int = 0,
) -> bytes:
    raw = name.encode("utf-16-le") + b"\x00\x00"
    if len(raw) > 64:
        raise ValueError(f"directory name too long: {name!r}")
    entry = bytearray(128)
    entry[0:len(raw)] = raw
    struct.pack_into("<H", entry, 64, len(raw))
    entry[66] = entry_type
    entry[67] = 1  # black
    struct.pack_into("<III", entry, 68, left, right, child)
    struct.pack_into("<I", entry, 116, start)
    struct.pack_into("<Q", entry, 120, size)
    return bytes(entry)


def build_cfb(streams: dict[str, bytes]) -> bytes:
    """이름→내용 매핑을 CFB 바이트열로."""
    names = list(streams)

    big = {n: streams[n] for n in names if len(streams[n]) >= MINI_CUTOFF}
    small = {n: streams[n] for n in names if len(streams[n]) < MINI_CUTOFF}

    # ── 미니 스트림 구성 ─────────────────────────────────────────
    mini_start: dict[str, int] = {}
    mini_blob = bytearray()
    for name, data in small.items():
        if not data:
            continue  # 빈 스트림은 섹터를 차지하지 않는다
        mini_start[name] = len(mini_blob) // MINI_SECTOR_SIZE
        mini_blob += _pad(data, MINI_SECTOR_SIZE)
    mini_sector_count = len(mini_blob) // MINI_SECTOR_SIZE

    # 미니 FAT — 미니 섹터를 스트림별로 순차 연결
    minifat = [FREESECT] * mini_sector_count
    for name, data in small.items():
        if not data:
            continue
        first = mini_start[name]
        used = (len(data) + MINI_SECTOR_SIZE - 1) // MINI_SECTOR_SIZE
        for i in range(used - 1):
            minifat[first + i] = first + i + 1
        minifat[first + used - 1] = ENDOFCHAIN
    minifat_bytes = _pad(b"".join(struct.pack("<I", v) for v in minifat), SECTOR_SIZE)
    minifat_sectors = len(minifat_bytes) // SECTOR_SIZE

    ministream_bytes = _pad(bytes(mini_blob), SECTOR_SIZE)
    ministream_sectors = len(ministream_bytes) // SECTOR_SIZE

    big_bytes = {n: _pad(d, SECTOR_SIZE) for n, d in big.items()}
    big_sectors = {n: len(d) // SECTOR_SIZE for n, d in big_bytes.items()}

    dir_entry_count = 1 + len(names)
    dir_sectors = (
        dir_entry_count + DIR_ENTRIES_PER_SECTOR - 1
    ) // DIR_ENTRIES_PER_SECTOR

    payload_sectors = (
        dir_sectors + minifat_sectors + ministream_sectors + sum(big_sectors.values())
    )
    # FAT 섹터 수는 자기 자신도 포함하므로 고정점까지 반복한다.
    fat_sectors = 1
    while True:
        total = fat_sectors + payload_sectors
        needed = max(1, (total + ENTRIES_PER_SECTOR - 1) // ENTRIES_PER_SECTOR)
        if needed == fat_sectors:
            break
        fat_sectors = needed

    # ── 섹터 배치 ────────────────────────────────────────────────
    cursor = fat_sectors
    dir_start = cursor
    cursor += dir_sectors
    minifat_start = cursor if minifat_sectors else ENDOFCHAIN
    cursor += minifat_sectors
    ministream_start = cursor if ministream_sectors else ENDOFCHAIN
    cursor += ministream_sectors
    big_start: dict[str, int] = {}
    for name, count in big_sectors.items():
        big_start[name] = cursor
        cursor += count
    total_sectors = cursor

    # ── FAT ─────────────────────────────────────────────────────
    fat = [FREESECT] * (fat_sectors * ENTRIES_PER_SECTOR)
    for i in range(fat_sectors):
        fat[i] = FATSECT

    def chain(start: int, count: int) -> None:
        for i in range(count - 1):
            fat[start + i] = start + i + 1
        fat[start + count - 1] = ENDOFCHAIN

    chain(dir_start, dir_sectors)
    if minifat_sectors:
        chain(minifat_start, minifat_sectors)
    if ministream_sectors:
        chain(ministream_start, ministream_sectors)
    for name, count in big_sectors.items():
        if count:
            chain(big_start[name], count)
    fat_bytes = b"".join(struct.pack("<I", v) for v in fat)

    # ── 디렉토리 ─────────────────────────────────────────────────
    entries = [
        _dir_entry(
            "Root Entry", 5,
            child=1 if names else FREESECT,
            start=ministream_start if ministream_sectors else ENDOFCHAIN,
            size=len(mini_blob),
        )
    ]
    for index, name in enumerate(names, start=1):
        data = streams[name]
        is_big = name in big
        entries.append(_dir_entry(
            name, 2,
            # 형제를 오른쪽으로만 이어붙인 축퇴 트리 — 읽기 구현이 모두 수용한다.
            right=index + 1 if index < len(names) else FREESECT,
            start=(big_start[name] if is_big else mini_start[name]) if data
                  else ENDOFCHAIN,  # 빈 스트림은 시작 섹터가 없다
            size=len(data),
        ))
    dir_bytes = _pad(b"".join(entries), SECTOR_SIZE)

    # ── 헤더 ─────────────────────────────────────────────────────
    header = bytearray(SECTOR_SIZE)
    header[0:8] = _SIGNATURE
    struct.pack_into("<H", header, 24, 0x003E)   # minor version
    struct.pack_into("<H", header, 26, 0x0003)   # major version (512B 섹터)
    struct.pack_into("<H", header, 28, 0xFFFE)   # little endian
    struct.pack_into("<H", header, 30, 9)        # sector shift → 512
    struct.pack_into("<H", header, 32, 6)        # mini sector shift → 64
    struct.pack_into("<I", header, 44, fat_sectors)
    struct.pack_into("<I", header, 48, dir_start)
    struct.pack_into("<I", header, 56, MINI_CUTOFF)
    struct.pack_into("<I", header, 60, minifat_start)
    struct.pack_into("<I", header, 64, minifat_sectors)
    struct.pack_into("<I", header, 68, ENDOFCHAIN)  # DIFAT 확장 없음
    struct.pack_into("<I", header, 72, 0)
    for i in range(109):
        value = i if i < fat_sectors else FREESECT
        struct.pack_into("<I", header, 76 + i * 4, value)

    body = bytearray(total_sectors * SECTOR_SIZE)

    def place(sector: int, data: bytes) -> None:
        offset = sector * SECTOR_SIZE
        body[offset:offset + len(data)] = data

    place(0, fat_bytes)
    place(dir_start, dir_bytes)
    if minifat_sectors:
        place(minifat_start, minifat_bytes)
    if ministream_sectors:
        place(ministream_start, ministream_bytes)
    for name in big_bytes:
        place(big_start[name], big_bytes[name])

    return bytes(header) + bytes(body)


def write_cfb(path: str, streams: dict[str, bytes]) -> str:
    with open(path, "wb") as f:
        f.write(build_cfb(streams))
    return path
