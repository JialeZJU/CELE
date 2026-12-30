#!/usr/bin/env python3


from __future__ import annotations

import calendar
import datetime


class DERError(ValueError):
    pass


class TLV:
    __slots__ = ("tag", "body", "raw")

    def __init__(self, tag, body, raw):
        self.tag = int(tag)
        self.body = bytes(body)
        self.raw = bytes(raw)

    def children(self):
        return parse_children(self.body)

    def __repr__(self):
        return f"TLV(tag=0x{self.tag:02x}, len={len(self.body)})"


def parse_one(buf, offset=0):
    if offset + 2 > len(buf):
        raise DERError("truncated header")
    start = offset
    tag = buf[offset]
    if tag & 0x1F == 0x1F:
        raise DERError("high tag number unsupported")
    length = buf[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0:
            raise DERError("indefinite length forbidden")
        if count > 4:
            raise DERError("length too large")
        if offset + count > len(buf):
            raise DERError("truncated length")
        length = int.from_bytes(buf[offset:offset + count], "big")
        offset += count
    end = offset + length
    if end > len(buf):
        raise DERError("truncated body")
    return TLV(tag, buf[offset:end], buf[start:end]), end


def parse_children(body):
    out = []
    offset = 0
    while offset < len(body):
        node, offset = parse_one(body, offset)
        out.append(node)
    return out


def parse_exact(raw):
    node, end = parse_one(raw, 0)
    if end != len(raw):
        raise DERError("trailing bytes")
    return node


def parse_int(body):
    if not body:
        raise DERError("empty integer")
    return int.from_bytes(body, "big", signed=True)


def parse_bool(body):
    if len(body) != 1:
        raise DERError("bad boolean")
    return body != b"\x00"


def parse_bitstring(body):
    if not body:
        raise DERError("empty bit string")
    return bytes(body[1:]), int(body[0])


def parse_oid(body):
    if not body:
        raise DERError("empty oid")
    first = body[0]
    parts = [first // 40, first % 40]
    value = 0
    for byte in body[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def parse_time(tag, body):
    text = body.decode("ascii", "strict")
    if tag == 0x17:
        if len(text) != 13 or not text.endswith("Z"):
            raise DERError("bad UTCTime")
        year = int(text[0:2])
        year = 2000 + year if year < 50 else 1900 + year
        rest = text[2:]
    elif tag == 0x18:
        if len(text) != 15 or not text.endswith("Z"):
            raise DERError("bad GeneralizedTime")
        year = int(text[0:4])
        rest = text[4:]
    else:
        raise DERError("not a time")
    month = int(rest[0:2])
    day = int(rest[2:4])
    hour = int(rest[4:6])
    minute = int(rest[6:8])
    second = int(rest[8:10])
    return calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))


def encode_length(length):
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, body):
    return bytes([tag]) + encode_length(len(body)) + bytes(body)


def der_int(value):
    value = int(value)
    if value < 0:
        raise DERError("negative integers unsupported")
    if value == 0:
        return tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def der_oid(dotted):
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) < 2:
        raise DERError("bad oid")
    body = bytearray([parts[0] * 40 + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def der_utf8(text):
    return tlv(0x0C, str(text).encode("utf-8"))


def der_ia5(text):
    return tlv(0x16, str(text).encode("ascii"))


def der_bool(value):
    return tlv(0x01, b"\xff" if value else b"\x00")


def der_bitstring(data, unused=0):
    return tlv(0x03, bytes([int(unused)]) + bytes(data))


def der_octets(data):
    return tlv(0x04, bytes(data))


def der_seq(*items):
    return tlv(0x30, b"".join(items))


def der_set(*items):
    return tlv(0x31, b"".join(items))


def der_explicit(number, body):
    return tlv(0xA0 | int(number), body)


def der_implicit(number, body):
    return tlv(0x80 | int(number), body)


def der_utctime(epoch):
    stamp = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    if stamp.year >= 2050:
        raise DERError("UTCTime range")
    return tlv(0x17, stamp.strftime("%y%m%d%H%M%SZ").encode("ascii"))
