"""Parse cumulative totals and fixed-width kernel counters."""


def unsigned(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise ValueError("Invalid unsigned integer")
    return int(value)


def uint64(value: str) -> int:
    counter = unsigned(value)
    if counter >= 1 << 64:
        raise ValueError("Counter exceeds uint64 range")
    return counter
