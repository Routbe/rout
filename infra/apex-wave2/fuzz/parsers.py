"""Strict-profile parsers, two independent implementations per format.

Profile (what ROUT actually accepts at its parser boundary, not the
full format): CBOR deterministic attestation profile (RFC 8949 core
deterministic encoding, no tags/floats/indefinite lengths), ASN.1 DER
(X.690 strict), PDF structural profile for signed documents (exact
xref offsets, no active content).  Implementation A is recursive,
implementation B is iterative/scanner based; the differential harness
requires identical accept/reject and identical canonical values.
"""
import re

MAX_SIZE = 65536
MAX_DEPTH = 32
MAX_ITEMS = 4096


class Reject(Exception):
    pass


# ---------------------------------------------------------------- CBOR A
def _cbor_head_a(data, pos):
    if pos >= len(data):
        raise Reject("eof")
    ib = data[pos]
    major, ai = ib >> 5, ib & 0x1F
    pos += 1
    if ai < 24:
        return major, ai, pos
    if ai == 24:
        if pos >= len(data) or data[pos] < 24:
            raise Reject("non-shortest")
        return major, data[pos], pos + 1
    if ai in (25, 26, 27):
        n = {25: 2, 26: 4, 27: 8}[ai]
        if pos + n > len(data):
            raise Reject("eof")
        v = int.from_bytes(data[pos:pos + n], "big")
        floor = {25: 256, 26: 65536, 27: 1 << 32}[ai]
        if v < floor:
            raise Reject("non-shortest")
        return major, v, pos + n
    raise Reject("reserved/indefinite")


def _cbor_a(data, pos, depth, budget):
    if depth > MAX_DEPTH or budget[0] <= 0:
        raise Reject("budget")
    budget[0] -= 1
    major, arg, pos = _cbor_head_a(data, pos)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major in (2, 3):
        if arg > MAX_SIZE or pos + arg > len(data):
            raise Reject("eof")
        raw = data[pos:pos + arg]
        if major == 3:
            try:
                return raw.decode("utf-8"), pos + arg
            except UnicodeDecodeError:
                raise Reject("utf8")
        return raw, pos + arg
    if major == 4:
        if arg > MAX_ITEMS:
            raise Reject("items")
        out = []
        for _ in range(arg):
            v, pos = _cbor_a(data, pos, depth + 1, budget)
            out.append(v)
        return out, pos
    if major == 5:
        if arg > MAX_ITEMS:
            raise Reject("items")
        out, seen, prev_enc = {}, set(), None
        for _ in range(arg):
            start = pos
            k, pos = _cbor_a(data, pos, depth + 1, budget)
            enc = data[start:pos]
            # RFC 8949 4.2.1: shorter encoded key first, then bytewise.
            order = (len(enc), enc)
            if prev_enc is not None and order <= prev_enc:
                raise Reject("map order/duplicate")
            prev_enc = order
            if isinstance(k, (list, dict)):
                raise Reject("unhashable key")
            if k in seen:
                raise Reject("duplicate key")
            seen.add(k)
            v, pos = _cbor_a(data, pos, depth + 1, budget)
            out[k] = v
        return out, pos
    if major == 7:
        if arg == 20:
            return False, pos
        if arg == 21:
            return True, pos
        if arg == 22:
            return None, pos
        raise Reject("simple/float not in profile")
    raise Reject("tag not in profile")


def cbor_parse_a(data):
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    v, pos = _cbor_a(data, 0, 0, [MAX_ITEMS])
    if pos != len(data):
        raise Reject("trailing")
    return v


# ---------------------------------------------------------------- CBOR B
def cbor_parse_b(data):
    """Iterative stack machine; independently coded from A."""
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    pos, items = 0, 0
    # stack frames: [kind, remaining, container, prev_order, pending_key]
    stack = []
    root = []
    while True:
        # deliver a completed value upward
        while root and stack and stack[-1][1] == 0:
            frame = stack.pop()
            root = [frame[2]]
        if root and not stack:
            break
        if pos >= len(data):
            raise Reject("eof")
        items += 1
        if items > MAX_ITEMS or len(stack) > MAX_DEPTH:
            raise Reject("budget")
        ib = data[pos]
        major, ai = ib >> 5, ib & 0x1F
        pos += 1
        if ai < 24:
            arg = ai
        elif ai == 24:
            if pos >= len(data) or data[pos] < 24:
                raise Reject("non-shortest")
            arg = data[pos]
            pos += 1
        elif ai in (25, 26, 27):
            n = 1 << (ai - 24)
            if pos + n > len(data):
                raise Reject("eof")
            arg = int.from_bytes(data[pos:pos + n], "big")
            if arg < (1 << (8 * (n // 2))):
                raise Reject("non-shortest")
            pos += n
        else:
            raise Reject("reserved/indefinite")
        start = pos - (1 if ai < 24 else 2 if ai == 24 else 1 + (1 << (ai - 24)))
        value = _sentinel = object()
        if major == 0:
            value = arg
        elif major == 1:
            value = -1 - arg
        elif major in (2, 3):
            if arg > MAX_SIZE or pos + arg > len(data):
                raise Reject("eof")
            raw = data[pos:pos + arg]
            pos += arg
            if major == 3:
                try:
                    value = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise Reject("utf8")
            else:
                value = bytes(raw)
        elif major == 4:
            if arg > MAX_ITEMS:
                raise Reject("items")
            if arg == 0:
                value = []
            else:
                stack.append(["arr", arg, [], None, None])
                continue
        elif major == 5:
            if arg > MAX_ITEMS:
                raise Reject("items")
            if arg == 0:
                value = {}
            else:
                stack.append(["map", arg * 2, {}, None, None])
                continue
        elif major == 7 and arg in (20, 21, 22):
            value = {20: False, 21: True, 22: None}[arg]
        else:
            raise Reject("not in profile")
        enc = data[start:pos]
        # attach value to innermost frame (or root)
        while True:
            if not stack:
                if root:
                    raise Reject("trailing")
                root = [value]
                break
            frame = stack[-1]
            if frame[0] == "arr":
                frame[2].append(value)
                frame[1] -= 1
            else:  # map: even remaining = expecting key
                if frame[1] % 2 == 0:
                    if isinstance(value, (list, dict)):
                        raise Reject("unhashable key")
                    order = (len(enc), enc)
                    if frame[3] is not None and order <= frame[3]:
                        raise Reject("map order/duplicate")
                    frame[3] = order
                    if value in frame[2]:
                        raise Reject("duplicate key")
                    frame[4] = value
                else:
                    frame[2][frame[4]] = value
                    frame[4] = None
                frame[1] -= 1
            if frame[1] == 0:
                stack.pop()
                value = frame[2]
                enc = b""  # container key encodings checked by A-side rule
                # A container used as a map key is rejected above by type;
                # ordering of container keys therefore never reaches here.
                continue
            break
    if pos != len(data):
        raise Reject("trailing")
    return root[0]


# ----------------------------------------------------------------- DER A
def _der_len_a(data, pos):
    if pos >= len(data):
        raise Reject("eof")
    b = data[pos]
    pos += 1
    if b < 0x80:
        return b, pos
    n = b & 0x7F
    if n == 0:
        raise Reject("indefinite")
    if n > 4 or pos + n > len(data):
        raise Reject("length")
    if data[pos] == 0:
        raise Reject("non-minimal length")
    v = int.from_bytes(data[pos:pos + n], "big")
    if v < 0x80:
        raise Reject("non-minimal length")
    return v, pos + n


def _der_tag_a(data, pos):
    if pos >= len(data):
        raise Reject("eof")
    b = data[pos]
    pos += 1
    cls, cons, tag = b >> 6, bool(b & 0x20), b & 0x1F
    if tag == 0x1F:
        tag = 0
        first = True
        while True:
            if pos >= len(data):
                raise Reject("eof")
            c = data[pos]
            pos += 1
            if first and (c & 0x7F) == 0:
                raise Reject("non-minimal tag")
            first = False
            tag = (tag << 7) | (c & 0x7F)
            if tag > 0xFFFFFF:
                raise Reject("tag too large")
            if not c & 0x80:
                break
        if tag < 31:
            raise Reject("non-minimal tag")
    return cls, cons, tag, pos


_CONSTRUCTED_UNIVERSAL = {16, 17}          # SEQUENCE, SET
_PRIMITIVE_UNIVERSAL = {1, 2, 3, 4, 5, 6, 10, 12, 19, 20, 22, 23, 24, 26, 27, 28, 30}
_PRINTABLE = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?")


def _der_content_a(cls, cons, tag, content, data, start, depth, budget):
    if cls == 0:
        if tag in _CONSTRUCTED_UNIVERSAL and not cons:
            raise Reject("constructed required")
        if tag in _PRIMITIVE_UNIVERSAL and cons:
            raise Reject("primitive required")
        if tag == 1 and (len(content) != 1 or content[0] not in (0, 0xFF)):
            raise Reject("boolean")
        if tag == 2:
            if not content:
                raise Reject("integer empty")
            if len(content) > 1 and ((content[0] == 0 and not content[1] & 0x80)
                                     or (content[0] == 0xFF and content[1] & 0x80)):
                raise Reject("integer non-minimal")
        if tag == 3:
            if not content or content[0] > 7:
                raise Reject("bit string")
            if len(content) == 1 and content[0] != 0:
                raise Reject("bit string empty")
            if content[0] and content[-1] & ((1 << content[0]) - 1):
                raise Reject("bit string padding")
        if tag == 5 and content:
            raise Reject("null")
        if tag == 6:
            if not content or content[-1] & 0x80:
                raise Reject("oid")
            i = 1
            while i < len(content):
                if content[i] == 0x80:
                    raise Reject("oid non-minimal arc")
                while i < len(content) and content[i] & 0x80:
                    i += 1
                i += 1
        if tag == 12:
            try:
                content.decode("utf-8")
            except UnicodeDecodeError:
                raise Reject("utf8")
        if tag == 19 and any(c not in _PRINTABLE for c in content):
            raise Reject("printable")
        if tag == 22 and any(c > 127 for c in content):
            raise Reject("ia5")
        if tag == 23 and not re.fullmatch(rb"\d{12}Z", content):
            raise Reject("utctime")
        if tag == 24 and not re.fullmatch(rb"\d{14}Z", content):
            raise Reject("generalizedtime")
    if cons:
        children, pos = [], 0
        encs = []
        while pos < len(content):
            child, pos, enc = _der_a(content, pos, depth + 1, budget)
            children.append(child)
            encs.append(enc)
        if cls == 0 and tag == 17 and encs != sorted(encs):
            raise Reject("set not sorted")
        return (cls, tag, tuple(children))
    return (cls, tag, bytes(content))


def _der_a(data, pos, depth, budget):
    if depth > MAX_DEPTH or budget[0] <= 0:
        raise Reject("budget")
    budget[0] -= 1
    start = pos
    cls, cons, tag, pos = _der_tag_a(data, pos)
    length, pos = _der_len_a(data, pos)
    if length > MAX_SIZE or pos + length > len(data):
        raise Reject("eof")
    content = data[pos:pos + length]
    node = _der_content_a(cls, cons, tag, content, data, start, depth, budget)
    return node, pos + length, data[start:pos + length]


def der_parse_a(data):
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    node, pos, _ = _der_a(data, 0, 0, [MAX_ITEMS])
    if pos != len(data):
        raise Reject("trailing")
    return node


# ----------------------------------------------------------------- DER B
def der_parse_b(data):
    """Iterative TLV scanner with explicit end-offset stack."""
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    # frame: [end, cls, tag, children, child_encodings]
    stack = []
    pos, items, root = 0, 0, None
    while True:
        while stack and pos == stack[-1][0]:
            end, cls, tag, children, encs = stack.pop()
            if cls == 0 and tag == 17 and encs != sorted(encs):
                raise Reject("set not sorted")
            node = (cls, tag, tuple(children))
            if stack:
                stack[-1][3].append(node)
            else:
                root = node
        if root is not None:
            break
        if pos >= len(data):
            raise Reject("eof")
        if stack and pos > stack[-1][0]:
            raise Reject("overrun")
        items += 1
        if items > MAX_ITEMS or len(stack) > MAX_DEPTH:
            raise Reject("budget")
        start = pos
        b = data[pos]
        pos += 1
        cls, cons, tag = b >> 6, bool(b & 0x20), b & 0x1F
        if tag == 0x1F:
            tag, first = 0, True
            while True:
                if pos >= len(data):
                    raise Reject("eof")
                c = data[pos]
                pos += 1
                if first and not (c & 0x7F):
                    raise Reject("non-minimal tag")
                first = False
                tag = tag * 128 + (c & 0x7F)
                if tag > 0xFFFFFF:
                    raise Reject("tag too large")
                if c < 0x80:
                    break
            if tag < 31:
                raise Reject("non-minimal tag")
        if pos >= len(data):
            raise Reject("eof")
        lb = data[pos]
        pos += 1
        if lb < 0x80:
            length = lb
        else:
            n = lb & 0x7F
            if n == 0 or n > 4 or pos + n > len(data):
                raise Reject("indefinite/length")
            if data[pos] == 0:
                raise Reject("non-minimal length")
            length = int.from_bytes(data[pos:pos + n], "big")
            if length < 0x80:
                raise Reject("non-minimal length")
            pos += n
        end = pos + length
        if length > MAX_SIZE or end > len(data):
            raise Reject("eof")
        if stack and end > stack[-1][0]:
            raise Reject("overrun")
        content = data[pos:end]
        # content rules, independently re-derived
        if cls == 0:
            if tag in (16, 17) and not cons:
                raise Reject("constructed required")
            if tag in _PRIMITIVE_UNIVERSAL and cons:
                raise Reject("primitive required")
            if tag == 1 and content not in (b"\x00", b"\xff"):
                raise Reject("boolean")
            if tag == 2 and (not content or (len(content) > 1 and
                              content[:2] in (bytes([0, content[1]]),) and not content[1] & 0x80) or
                              (len(content) > 1 and content[0] == 0xFF and content[1] & 0x80)):
                raise Reject("integer")
            if tag == 3 and (not content or content[0] > 7
                             or (len(content) == 1 and content[0])
                             or (content[0] and content[-1] % (1 << content[0]))):
                raise Reject("bit string")
            if tag == 5 and content:
                raise Reject("null")
            if tag == 6:
                if not content or content[-1] >= 0x80:
                    raise Reject("oid")
                arcs = content[1:].split(b"\x80")
                # a 0x80 byte anywhere starts a non-minimal arc encoding
                if b"\x80" in content[1:]:
                    # only illegal at arc start; arc starts follow a byte <0x80
                    for i in range(1, len(content)):
                        if content[i] == 0x80 and content[i - 1] < 0x80:
                            raise Reject("oid non-minimal arc")
            if tag == 12:
                try:
                    content.decode("utf-8")
                except UnicodeDecodeError:
                    raise Reject("utf8")
            if tag == 19 and any(c not in _PRINTABLE for c in content):
                raise Reject("printable")
            if tag == 22 and any(c > 127 for c in content):
                raise Reject("ia5")
            if tag == 23 and not re.fullmatch(rb"[0-9]{12}Z", content):
                raise Reject("utctime")
            if tag == 24 and not re.fullmatch(rb"[0-9]{14}Z", content):
                raise Reject("generalizedtime")
        if stack:
            stack[-1][4].append(data[start:end])
        if cons:
            if end == pos:  # empty constructed
                node = (cls, tag, ())
                if stack:
                    stack[-1][3].append(node)
                else:
                    root = node
                pos = end
            else:
                stack.append([end, cls, tag, [], []])
                pos = pos
        else:
            node = (cls, tag, bytes(content))
            if stack:
                stack[-1][3].append(node)
            else:
                root = node
            pos = end
    if pos != len(data):
        raise Reject("trailing")
    return root


# ----------------------------------------------------------------- PDF
_ACTIVE = (b"/JavaScript", b"/JS", b"/Launch", b"/EmbeddedFile", b"/OpenAction",
           b"/AA", b"/RichMedia", b"/XFA")


def build_pdf(objects, root=1):
    """Deterministic minimal PDF with exact xref (seed builder)."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for num in sorted(objects):
        offsets[num] = len(out)
        out += b"%d 0 obj\n" % num + objects[num] + b"\nendobj\n"
    xref = len(out)
    size = max(objects) + 1
    out += b"xref\n0 %d\n" % size
    out += b"0000000000 65535 f \n"
    for num in range(1, size):
        out += b"%010d 00000 n \n" % offsets.get(num, 0)
    out += (b"trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
            % (size, root, xref))
    return bytes(out)


def pdf_parse_a(data):
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    if any(tok in data for tok in _ACTIVE):
        raise Reject("active content")
    m = re.match(rb"%PDF-(1\.[0-7]|2\.0)\n%[^\n]*\n", data)
    if not m:
        raise Reject("header")
    version = m.group(1).decode()
    if not data.rstrip().endswith(b"%%EOF"):
        raise Reject("eof marker")
    sx = re.search(rb"startxref\s*(\d+)\s*%%EOF\s*$", data)
    if not sx:
        raise Reject("startxref")
    xref_off = int(sx.group(1))
    if data[xref_off:xref_off + 4] != b"xref":
        raise Reject("xref offset")
    xm = re.match(rb"xref\n0 (\d+)\n", data[xref_off:])
    if not xm:
        raise Reject("xref header")
    size = int(xm.group(1))
    entries = data[xref_off + xm.end():]
    lines = entries.split(b"\n")
    if len(lines) < size:
        raise Reject("xref entries")
    offsets = {}
    for num in range(size):
        em = re.fullmatch(rb"(\d{10}) (\d{5}) ([nf]) ", lines[num])
        if not em:
            raise Reject("xref entry format")
        if em.group(3) == b"n":
            offsets[num] = int(em.group(1))
    # trailer must immediately follow the xref entries (no spliced
    # second xref/trailer may rescue a corrupt first table)
    after_entries = xref_off + xm.end() + sum(len(l) + 1 for l in lines[:size])
    tm = re.match(rb"trailer\n<<([^>]*)>>\nstartxref\n(\d+)\n", data[after_entries:])
    if tm and int(tm.group(2)) != xref_off:
        raise Reject("startxref mismatch")
    if not tm:
        raise Reject("trailer")
    fm = re.fullmatch(rb" /Size (\d+) /Root (\d+) 0 R ", tm.group(1))
    if not fm or int(fm.group(1)) != size:
        raise Reject("trailer fields")
    root = int(fm.group(2))
    if root not in offsets:
        raise Reject("root not in xref")
    for num, off in offsets.items():
        if not re.match(rb"%d 0 obj\n" % num, data[off:off + 16]):
            raise Reject("object offset mismatch")
        end = data.find(b"endobj", off)
        if end < 0:
            raise Reject("endobj")
        body = data[off:end]
        lm = re.search(rb"/Length (\d+)", body)
        if b"stream\n" in body:
            if not lm:
                raise Reject("stream length missing")
            sstart = body.index(b"stream\n") + 7
            send = body.rfind(b"\nendstream")
            if send < 0:
                raise Reject("endstream missing")
            if send - sstart != int(lm.group(1)):
                raise Reject("stream length mismatch")
    # no object outside the xref table
    found = {int(x) for x in re.findall(rb"(?m)^(\d+) 0 obj\n", data)}
    if found != set(offsets):
        raise Reject("object set mismatch")
    return (version, tuple(sorted(offsets)), root)


def pdf_parse_b(data):
    """Scanner implementation: walks offsets instead of regex search."""
    if not data or len(data) > MAX_SIZE:
        raise Reject("size")
    for tok in _ACTIVE:
        if data.find(tok) >= 0:
            raise Reject("active content")
    if not data.startswith(b"%PDF-"):
        raise Reject("header")
    nl = data.find(b"\n")
    try:
        version = data[5:nl].decode("ascii") if nl > 0 else ""
    except UnicodeDecodeError:
        raise Reject("version")
    if version not in ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "2.0"):
        raise Reject("version")
    if nl < 0 or not data[nl + 1:nl + 2] == b"%":
        raise Reject("binary comment")
    stripped = data.rstrip()
    if not stripped.endswith(b"%%EOF"):
        raise Reject("eof marker")
    sx = stripped.rfind(b"startxref")
    if sx < 0:
        raise Reject("startxref")
    tail = stripped[sx:]
    tm2 = re.fullmatch(rb"startxref\n(\d+)\n%%EOF", tail)
    if not tm2:
        raise Reject("startxref value")
    num = tm2.group(1)
    xref_off = int(num)
    if data[xref_off:xref_off + 5] != b"xref\n":
        raise Reject("xref offset")
    rest = data[xref_off + 5:]
    head, _, rest = rest.partition(b"\n")
    parts = head.split(b" ")
    if len(parts) != 2 or parts[0] != b"0" or not parts[1].isdigit():
        raise Reject("xref header")
    size = int(parts[1])
    offsets = {}
    for num_i in range(size):
        line, _, rest = rest.partition(b"\n")
        if len(line) != 19 or line[10:11] != b" " or line[16:17] != b" " \
                or line[18:19] != b" " or not line[:10].isdigit() \
                or not line[11:16].isdigit() or line[17:18] not in (b"n", b"f"):
            raise Reject("xref entry format")
        if line[17:18] == b"n":
            offsets[num_i] = int(line[:10])
    if not rest.startswith(b"trailer\n<<"):
        raise Reject("trailer")
    tend = rest.find(b">>")
    if tend < 0:
        raise Reject("trailer")
    tail = rest[tend + 2:]
    if not tail.startswith(b"\nstartxref\n"):
        raise Reject("trailer tail")
    tail_num = tail[11:].split(b"\n")[0]
    if not tail_num.isdigit() or int(tail_num) != xref_off:
        raise Reject("startxref mismatch")
    trailer = rest[10:tend]
    fm = re.fullmatch(rb" /Size (\d+) /Root (\d+) 0 R ", trailer)
    if not fm or int(fm.group(1)) != size:
        raise Reject("trailer fields")
    root = int(fm.group(2))
    if root not in offsets:
        raise Reject("root not in xref")
    seen = set()
    pos = 0
    while True:
        pos = data.find(b" obj\n", pos)
        if pos < 0:
            break
        start = data.rfind(b"\n", 0, pos) + 1
        head = data[start:pos].split(b" ")
        if len(head) == 2 and head[0].isdigit() and head[1] == b"0":
            seen.add(int(head[0]))
        pos += 5
    if seen != set(offsets):
        raise Reject("object set mismatch")
    for num_i, off in offsets.items():
        expect = b"%d 0 obj\n" % num_i
        if data[off:off + len(expect)] != expect:
            raise Reject("object offset mismatch")
        end = data.find(b"endobj", off)
        if end < 0:
            raise Reject("endobj")
        body = data[off:end]
        si = body.find(b"stream\n")
        if si >= 0:
            lm = re.search(rb"/Length (\d+)", body)
            if not lm:
                raise Reject("stream length missing")
            ei = body.rfind(b"\nendstream")
            if ei < 0 or ei - (si + 7) != int(lm.group(1)):
                raise Reject("stream length mismatch")
    return (version, tuple(sorted(offsets)), root)
