"""SIP002 and legacy SS links; never split a compound SS2022 password."""
import base64
import re
from urllib.parse import urlsplit, unquote, parse_qsl

METHODS = frozenset({'2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305','aes-128-gcm','aes-256-gcm',
    'chacha20-poly1305','chacha20-ietf-poly1305','xchacha20-poly1305','xchacha20-ietf-poly1305'})


def decode(value):
    try:
        return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True).decode('utf-8')
    except (ValueError, UnicodeError):
        raise ValueError('Shadowsocks: некорректный base64') from None


def parse(source, tag):
    if (len(source.encode()) > 32768 or any(ord(c) < 32 for c in source)
            or re.search(r'%(?![0-9a-fA-F]{2})',source)):
        raise ValueError('Shadowsocks: некорректная ссылка')
    raw = source[5:].split('#',1)[0]
    head, _, query = raw.partition('?')
    if '@' not in head:
        head = decode(unquote(head.rstrip('/')))
    auth, separator, address = head.rpartition('@')
    if not separator: raise ValueError('Shadowsocks: отсутствует сервер')
    auth = unquote(auth)
    if ':' not in auth: auth = decode(auth)
    method, separator, password = auth.partition(':')
    if not separator or method not in METHODS or not password:
        raise ValueError('Shadowsocks: проверьте метод и пароль')
    server = urlsplit('ss://' + address)
    if not server.hostname or not server.port or server.path not in ('','/'):
        raise ValueError('Shadowsocks: некорректный адрес или порт')
    pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True) if query else []
    params = dict(pairs)
    if len(params)!=len(pairs) or set(params)-{'type'} or params.get('type','tcp') not in ('tcp','raw'):
        raise ValueError('Shadowsocks: plugin/параметры транспорта задавайте через JSON')
    return {'tag':tag,'protocol':'shadowsocks','settings':{'address':server.hostname,
        'port':server.port,'method':method,'password':password},'streamSettings':{'network':'tcp','security':'none'}}
