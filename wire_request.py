"""Deterministic advisory HTTP envelope. No credentials or network transport."""
import hashlib
import json
from typing import NamedTuple
from providers import ENDPOINTS, SYSTEM


class WireRequest(NamedTuple):
    method: str
    url: str
    headers: tuple
    body: bytes


def serialize(packet):
    # Only the two existing advisory contracts are enabled for local preparation.
    provider = packet['provider']
    if provider not in ENDPOINTS:
        raise ValueError('No serialized contract for provider')
    headers = (('content-type', 'application/json'),)
    if provider == 'claude':
        headers += (('anthropic-version', '2023-06-01'),)
        body = {'model': packet['model'], 'max_tokens': packet['max_output_tokens'],
                'system': SYSTEM, 'messages': [{'role': 'user', 'content': packet['message']}]}
    else:
        body = {'model': packet['model'], 'store': False,
                'max_output_tokens': packet['max_output_tokens'],
                'input': [{'role': 'system', 'content': SYSTEM},
                          {'role': 'user', 'content': packet['message']}]}
    return WireRequest('POST', ENDPOINTS[provider], headers,
                       json.dumps(body, sort_keys=True, separators=(',', ':'),
                                  ensure_ascii=False, allow_nan=False).encode('utf-8'))


def wire_digest(wire):
    if type(wire) is not WireRequest or type(wire.body) is not bytes:
        raise ValueError('Exact immutable wire request required')
    # Length-prefix metadata and body so different envelopes cannot alias.
    if (type(wire.method) is not str or type(wire.url) is not str
            or type(wire.headers) is not tuple
            or any(type(pair) is not tuple or len(pair) != 2
                   or any(type(value) is not str for value in pair) for pair in wire.headers)):
        raise ValueError('Invalid wire metadata')
    metadata = json.dumps([wire.method, wire.url, wire.headers],
                          ensure_ascii=True, separators=(',', ':')).encode('ascii')
    if len(metadata) > 4096 or len(wire.body) > 65536:
        raise ValueError('Wire request too large')
    return hashlib.sha256(len(metadata).to_bytes(8, 'big') + metadata + wire.body).hexdigest()
