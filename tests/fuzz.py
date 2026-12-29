#!/usr/bin/env python3
"""Whole-API differential fuzzer for sven-json.

    cd sven-json/tests && sven build --release && python3 fuzz.py 100000 [--seed N]

Compares parse (status, every node, capacity limit), next_child, find, get_i64, get_bool,
serialize, decode_string, write_string and write_int with a reference model. Failing
inputs are minimised and saved as fail_*.repr.
"""
import argparse, collections, json, os, random, re, subprocess, sys, time
from concurrent.futures import ProcessPoolExecutor

sys.setrecursionlimit(20000)
BATCH = 2000
MAX_LEN = 20000
I64_MIN, I64_MAX = -2**63, 2**63 - 1
NULL, BOOL, NUMBER, TEXT, ARRAY, OBJECT = range(6)

# ---------------------------------------------------------------- reference model

STRING = re.compile(rb'"(?:[^"\\\x00-\x1f]|\\["\\/bfnrt]|\\u[0-9a-fA-F]{4})*"')
NUM = re.compile(rb'-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?')
SPACE = re.compile(rb'[ \t\r\n]*')

class Bad(Exception): pass
class Full(Exception): pass

def utf8(b):
    try:
        b.decode('utf-8')
        return True
    except UnicodeDecodeError:
        return False

def parse(t, capacity):
    """Recursive descent. Nodes are [kind, parent, start, end, key_start, key_end]."""
    nodes = []
    def skip(p):
        return SPACE.match(t, p).end()
    def string(p):
        m = STRING.match(t, p)
        if not m or not utf8(m.group()):
            raise Bad
        return m.end()
    def value(p, parent, ks, ke):
        p = skip(p)
        if p == len(t):
            raise Bad
        if len(nodes) == capacity:
            raise Full
        c, me = t[p:p + 1], len(nodes)
        if c in (b'{', b'['):
            obj = c == b'{'
            node = [OBJECT if obj else ARRAY, parent, p, p, ks, ke]
            nodes.append(node)
            close = b'}' if obj else b']'
            p = skip(p + 1)
            if t[p:p + 1] != close:
                while True:
                    k0 = k1 = -1
                    if obj:
                        p = skip(p)
                        end = string(p)
                        k0, k1 = p + 1, end - 1
                        p = skip(end)
                        if t[p:p + 1] != b':':
                            raise Bad
                        p += 1
                    p = skip(value(p, me, k0, k1))
                    if t[p:p + 1] == close:
                        break
                    if t[p:p + 1] != b',':
                        raise Bad
                    p += 1
            node[3] = p + 1
            return p + 1
        if c == b'"':
            end = string(p)
            nodes.append([TEXT, parent, p + 1, end - 1, ks, ke])
            return end
        for word, kind in ((b'true', BOOL), (b'false', BOOL), (b'null', NULL)):
            if t.startswith(word, p):
                nodes.append([kind, parent, p, p + len(word), ks, ke])
                return p + len(word)
        m = NUM.match(t, p)
        if not m:
            raise Bad
        nodes.append([NUMBER, parent, p, m.end(), ks, ke])
        return m.end()
    try:
        if skip(value(0, -1, -1, -1)) != len(t):
            raise Bad
    except Bad:
        return 'S', nodes
    except Full:
        return 'F', nodes
    return 'O', nodes

def std_accepts(t):
    """Second opinion on validity from the standard library."""
    def reject(_): raise ValueError
    try:
        json.loads(t.decode('utf-8'), parse_constant=reject, parse_int=len, parse_float=len)
        return True
    except (ValueError, UnicodeDecodeError):
        return False

ESCAPES = {98: 8, 102: 12, 110: 10, 114: 13, 116: 9, 34: 34, 92: 92, 47: 47}

def decode(raw):
    out, i = bytearray(), 0
    def hex4(p):
        h = raw[p:p + 4]
        return int(h, 16) if re.fullmatch(rb'[0-9a-fA-F]{4}', h) else -1
    while i < len(raw):
        if raw[i] != 92:
            out.append(raw[i]); i += 1
            continue
        if len(raw) - i < 2:
            return None
        e, i = raw[i + 1], i + 2
        if e != ord('u'):
            if e not in ESCAPES:
                return None
            out.append(ESCAPES[e])
            continue
        code = hex4(i)
        if code < 0 or 0xDC00 <= code <= 0xDFFF:
            return None
        i += 4
        if 0xD800 <= code <= 0xDBFF:
            low = hex4(i + 2) if raw[i:i + 2] == b'\\u' else -1
            if not 0xDC00 <= low <= 0xDFFF:
                return None
            code, i = 0x10000 + (code - 0xD800) * 1024 + low - 0xDC00, i + 6
        out += chr(code).encode('utf-8')
    return bytes(out)

def encode(b):
    if not utf8(b):
        return None
    out = bytearray(b'"')
    for c in b:
        if c in (34, 92): out += bytes((92, c))
        elif c < 32: out += b'\\u00%02x' % c
        else: out.append(c)
    return bytes(out + b'"')

def squeeze(t):
    return b''.join(m.group() for m in re.finditer(rb'"(?:[^"\\]|\\.)*"|[^" \t\r\n]+', t))

def dots(b):
    return ' =' + ''.join('%d.' % x for x in b)

def expected(case, stats):
    capacity, integer, key, t = case
    status, nodes = parse(t, capacity)
    if status != 'F' and std_accepts(t) != (status == 'O'):
        raise AssertionError(f'the two reference parsers disagree on {t!r}')
    stats[status] += 1
    if status == 'O':
        children = [[] for _ in nodes]
        for i, n in enumerate(nodes[1:], 1):
            children[n[1]].append(i)
        line = f'O {len(nodes)}'
        for i, (kind, parent, s, e, ks, ke) in enumerate(nodes):
            found = next((c for c in children[i] if nodes[c][4] >= 0 and t[nodes[c][4]:nodes[c][5]] == key), -1)
            number, got_number, raw = 77, 0, t[s:e]
            if kind == NUMBER and re.fullmatch(rb'-?[0-9]+', raw) and I64_MIN <= int(raw) <= I64_MAX:
                number, got_number = int(raw), 1
            got_flag = int(kind == BOOL)
            flag = int(kind == BOOL and raw == b'true')
            line += f' N{kind},{parent},{s},{e},{ks},{ke} C' + ''.join(f'{c}.' for c in children[i])
            line += f' F{found} V{got_number},{number},{got_flag},{flag}'
            if kind == TEXT:
                d = decode(raw)
                line += ' =BAD' if d is None else dots(d)
                stats['bad_surrogate'] += d is None
            stats['find_hit'] += found >= 0
            stats['get_i64'] += got_number
            stats['nodes'] += 1
        line += ' S' + dots(b'#' + squeeze(t))
    else:
        line = status
    w, d = encode(t), decode(t)
    line += ' W0' if w is None else ' W1' + dots(b'#' + w)
    line += ' D0' if d is None else ' D1' + dots(d)
    line += ' I' + dots(str(integer).encode())
    stats['write_ok'] += w is not None
    stats['decode_ok'] += d is not None
    return line.encode()

# ---------------------------------------------------------------- generator

SCALARS = [b'0', b'-0', b'7', b'-12', b'1.5', b'-12.5e+3', b'1E2', b'1e999', b'true', b'false', b'null'] + [
    str(v).encode() for v in (I64_MAX, I64_MAX + 1, I64_MIN, I64_MIN - 1, 10**18, 10**25)]
PIECES = [s.encode() for s in [
    'a', 'b', ' ', '/', '{', ']', ':', ',', 'привіт', '€', '😀', '\x7f', '\u2028', '\ud7ff', '\U0010ffff',
    '\\n', '\\t', '\\b', '\\f', '\\r', '\\"', '\\\\', '\\/', '\\u0000', '\\u0061', '\\u007F', '\\u0080',
    '\\u07ff', '\\u0800', '\\uFFFF', '\\ud83d\\ude00', '\\udbff\\udfff', '\\ud800', '\\udc00',
    '\\ud800\\u0041', '\\ud800\\ud800'] if s != '\ud7ff'] + [b'\xed\x9f\xbf']
KEYS = [b'', b'a', b'b', b'port', b'a\\n', b'\\u0061', 'ключ'.encode()]
JUNK = [b'01', b'1.', b'.5', b'-', b'+1', b'1e+', b'nul', b'NaN', b'"\\x"', b'"\\u12g4"', b'\t', b'"', b'\\',
        b'{', b'}', b'[', b']', b',', b':', b'//', b'\x00', b'\x1f', b'\x80', b'\xc0\xaf', b'\xc2',
        b'\xe0\x80\x80', b'\xed\xa0\x80', b'\xf0\x80\x80\x80', b'\xf4\x90\x80\x80', b'\xff', b'\xef\xbb\xbf']

def ws(r):
    return bytes(r.choice(b' \t\r\n') for _ in range(r.randint(1, 3))) if r.random() < .12 else b''

def content(r):
    n = r.randint(100, 600) if r.random() < .002 else r.randint(0, 5)
    return b''.join(r.choice(PIECES) for _ in range(n))

def key_text(r):
    return r.choice(KEYS) if r.random() < .8 else content(r)

def value(r, depth):
    x = r.random()
    if depth < 5 and x < (.4 if depth == 0 else .17):
        body = b','.join(value(r, depth + 1) for _ in range(r.randint(0, 5)))
        v = b'[' + body + ws(r) + b']'
    elif depth < 5 and x < (.85 if depth == 0 else .34):
        body = b','.join(ws(r) + b'"' + key_text(r) + b'"' + ws(r) + b':' + value(r, depth + 1)
                         for _ in range(r.randint(0, 5)))
        v = b'{' + body + ws(r) + b'}'
    else:
        v = b'"' + content(r) + b'"' if r.random() < .4 else r.choice(SCALARS)
    return ws(r) + v + ws(r)

def mutate(r, b):
    b = bytearray(b)
    for _ in range(r.randint(1, 3)):
        i, op = r.randrange(len(b) + 1), r.randrange(7)
        if op == 0: b[i:i] = bytes([r.randrange(256)])
        elif op == 1: del b[i:i + r.randint(1, 4)]
        elif op == 2: b[i:i] = r.choice(JUNK)
        elif op == 3: del b[i:]
        elif op == 4: b[i:i] = b[i:i + r.randint(1, 20)]
        elif op == 5: b[i:i] = r.choice(PIECES)
        elif i < len(b): b[i] ^= 1 << r.randrange(8)
    return bytes(b)

def make(r):
    x = r.random()
    if x < .0005:        # deep
        d = r.randint(20, 1005)
        t = b'[' * d + b']' * d
    elif x < .001:       # wide object
        n = r.randint(100, 800)
        t = b'{' + b','.join(b'"%d":%d' % (i % 90, i) for i in range(n)) + b'}'
    elif x < .12:        # bare string contents, for decode_string and write_string
        t = content(r)
        if r.random() < .5: t = mutate(r, t)
    elif x < .18:        # token soup
        t = b''.join(r.choice(JUNK + SCALARS + [b' ']) for _ in range(r.randint(0, 9)))
    else:
        t = value(r, 0)
        if x > .65: t = mutate(r, t)
    t = t[:MAX_LEN]
    status, nodes = parse(t, 2000)
    keys = [t[n[4]:n[5]] for n in nodes if n[4] >= 0]
    key = r.choice(keys) if keys and r.random() < .75 else key_text(r)
    # capacity: usually roomy, often right at the edge
    capacity = 1100 if r.random() < .75 else max(0, min(2000, len(nodes) + r.randint(-3, 1)))
    integer = r.choice([0, 1, -1, 10, -10, I64_MIN, I64_MAX, r.randint(I64_MIN, I64_MAX),
                        r.choice((-1, 1)) * (10 ** r.randint(0, 18) - r.randint(0, 1))])
    return capacity, integer, key[:MAX_LEN], t

# ---------------------------------------------------------------- running

def run(binary, cases):
    data = b'%d\n' % len(cases) + b''.join(
        b'%d\n%d\n%d\n%s%d\n%s' % (c, i, len(k), k, len(t), t) for c, i, k, t in cases)
    try:
        p = subprocess.run([binary], input=data, capture_output=True, timeout=120)
    except subprocess.TimeoutExpired:
        return 'timeout', []
    return p.returncode, p.stdout.split(b'\n')[:-1]

def fails(binary, case):
    code, lines = run(binary, [case])
    return code != 0 or lines != [expected(case, collections.Counter())]

def minimise(binary, case, budget=400):
    capacity, integer, key, t = case
    step = max(1, len(t) // 2)
    while step and budget:
        i = 0
        while i < len(t) and budget:
            shorter = t[:i] + t[i + step:]
            budget -= 1
            if fails(binary, (capacity, integer, key, shorter)): t = shorter
            else: i += step
        step //= 2
    return capacity, integer, key, t

def batch(job):
    binary, seed, index, size = job
    r = random.Random(f'{seed}:{index}')
    cases = [make(r) for _ in range(size)]
    stats, bad = collections.Counter(), []
    code, lines = run(binary, cases)
    if code != 0 or len(lines) != size:
        culprit = next((c for c in cases if fails(binary, c)), cases[0])
        return stats, [('crash (exit %s)' % code, culprit)]
    for c, got in zip(cases, lines):
        if got != expected(c, stats):
            bad.append(('mismatch', c))
    return stats, bad

def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument('cases', type=int, nargs='?', default=10000)
    ap.add_argument('--seed', type=int, default=1)
    ap.add_argument('--jobs', type=int, default=os.cpu_count())
    ap.add_argument('--binary', default=os.path.join(here, 'build', 'json_fuzz'))
    a = ap.parse_args()
    if a.cases < 1 or not os.path.exists(a.binary):
        sys.exit('need a positive case count and a built binary (sven build --release)')
    jobs = [(a.binary, a.seed, i, min(BATCH, a.cases - i * BATCH)) for i in range((a.cases + BATCH - 1) // BATCH)]
    total, failures, start = collections.Counter(), [], time.time()
    with ProcessPoolExecutor(a.jobs) as pool:
        for stats, bad in pool.map(batch, jobs):
            total += stats
            failures += bad
    print(f'seed {a.seed}: {a.cases} cases, {len(failures)} failures, {time.time() - start:.0f}s')
    print('  ' + ', '.join(f'{k}={total[k]}' for k in
          ('O', 'S', 'F', 'nodes', 'find_hit', 'get_i64', 'bad_surrogate', 'write_ok', 'decode_ok')))
    for n, (what, case) in enumerate(failures[:5]):
        small = minimise(a.binary, case)
        with open(f'fail_{a.seed}_{n}.repr', 'w') as f: f.write(repr(small))
        print(f'  {what}: capacity={small[0]} key={small[2][:40]!r} text={small[3][:80]!r}')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
