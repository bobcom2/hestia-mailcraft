"""The device map without the internet: squares drawn on this server from a map kept on disk.

The map is an extract of the Protomaps basemap (OpenStreetMap data) in one PMTiles file, made
once with the pmtiles tool (v-add-mdm-offline-map). When a square is neither kept nor can be
fetched from OpenStreetMap, hcp_mdm_map draws it from here: land, water, parks, buildings,
roads, street and place names. Plainer than OpenStreetMap's own pictures, but readable.
"""
import gzip
import io
import json
import math
import os
import struct
import time

STATE = '/var/lib/hestia-mdm-offline'
MAP = os.path.join(STATE, 'florida.pmtiles')
KEPT = os.path.join(STATE, 'drawn')          # squares drawn, kept a day (the map does not change)
KEEP = 86400
SIZE = 256
SS = 2                                       # drawn this many times larger, then scaled down: smooth edges
FONTS = ('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf')

# colours, close to OpenStreetMap's own
SEA = (170, 211, 223)
LAND = (242, 239, 233)
GREEN = {'park': (200, 250, 204), 'garden': (200, 250, 204), 'golf_course': (222, 246, 192), 'nature_reserve': (200, 230, 190),
         'national_park': (200, 230, 190), 'forest': (173, 209, 158), 'wood': (173, 209, 158), 'grass': (205, 235, 176),
         'meadow': (205, 235, 176), 'scrub': (200, 215, 171), 'wetland': (200, 225, 210), 'farmland': (238, 240, 213),
         'cemetery': (170, 203, 175), 'pitch': (170, 224, 203), 'playground': (223, 252, 226), 'beach': (255, 241, 186),
         'sand': (245, 233, 198), 'military': (243, 227, 221), 'aerodrome': (233, 231, 226), 'school': (255, 255, 229),
         'university': (255, 255, 229), 'college': (255, 255, 229), 'hospital': (255, 255, 229), 'industrial': (235, 219, 232),
         'commercial': (242, 218, 217), 'retail': (255, 214, 209), 'residential': (224, 223, 223)}
BUILDING = (217, 208, 201)
BUILDING_EDGE = (196, 182, 171)
ROAD = {  # kind: (fill, casing, width in pixels at zoom 16)
    'highway': ((232, 146, 162), (194, 74, 106), 9),
    'major_road': ((252, 214, 164), (198, 142, 78), 7.5),
    'minor_road': ((255, 255, 255), (190, 190, 190), 5.5),
    'path': ((250, 128, 114), None, 1.5),
    'other': ((255, 255, 255), (200, 200, 200), 3),
}
RAIL = (150, 150, 150)
TEXT = (51, 51, 51)
HALO = (255, 255, 255)


# ---- the PMTiles file (version 3) ----

def _varint(b, i):
    n = s = 0
    while True:
        c = b[i]
        i += 1
        n |= (c & 0x7F) << s
        if c < 0x80:
            return n, i
        s += 7


def _tile_id(z, x, y):
    """Where a square is in the file: the squares of the zooms before, then a Hilbert curve."""
    acc = ((1 << (2 * z)) - 1) // 3
    n = 1 << z
    d = 0
    s = n >> 1
    while s > 0:
        rx = 1 if x & s else 0
        ry = 1 if y & s else 0
        d += s * s * ((3 * rx) ^ ry)
        if ry == 0:
            if rx == 1:
                x = s - 1 - x
                y = s - 1 - y
            x, y = y, x
        s >>= 1
    return acc + d


class _Archive:
    def __init__(self, path):
        self.f = open(path, 'rb')
        h = self.f.read(127)
        if h[:7] != b'PMTiles' or h[7] != 3:
            raise ValueError('not a PMTiles file')
        (self.root_off, self.root_len, self.meta_off, self.meta_len, self.leaf_off, self.leaf_len,
         self.data_off, self.data_len) = struct.unpack_from('<8Q', h, 8)
        self.internal, self.tile_comp, self.tile_type, self.minz, self.maxz = struct.unpack_from('<BBBBB', h, 97)
        self.dirs = {}

    def _read(self, off, n):
        self.f.seek(off)
        return self.f.read(n)

    def _unpack(self, b):
        return gzip.decompress(b) if self.internal == 2 else b

    def _dir(self, off, n):
        key = (off, n)
        if key not in self.dirs:
            b = self._unpack(self._read(off, n))
            count, i = _varint(b, 0)
            ids, runs, lens, offs = [], [], [], []
            last = 0
            for _ in range(count):
                v, i = _varint(b, i)
                last += v
                ids.append(last)
            for _ in range(count):
                v, i = _varint(b, i)
                runs.append(v)
            for _ in range(count):
                v, i = _varint(b, i)
                lens.append(v)
            for k in range(count):
                v, i = _varint(b, i)
                offs.append(offs[k - 1] + lens[k - 1] if v == 0 and k > 0 else v - 1)
            if len(self.dirs) > 64:
                self.dirs.clear()
            self.dirs[key] = (ids, runs, lens, offs)
        return self.dirs[key]

    def tile(self, z, x, y):
        want = _tile_id(z, x, y)
        off, n = self.root_off, self.root_len
        for _ in range(4):
            ids, runs, lens, offs = self._dir(off, n)
            lo, hi = 0, len(ids) - 1
            k = -1
            while lo <= hi:
                mid = (lo + hi) // 2
                if ids[mid] <= want:
                    k, lo = mid, mid + 1
                else:
                    hi = mid - 1
            if k < 0:
                return None
            if runs[k] == 0:
                off, n = self.leaf_off + offs[k], lens[k]
                continue
            if want - ids[k] < runs[k]:
                b = self._read(self.data_off + offs[k], lens[k])
                return gzip.decompress(b) if self.tile_comp == 2 else b
            return None
        return None


# ---- the vector squares (Mapbox Vector Tile) ----

def _fields(b):
    """(field, wire type, value) of a protobuf message."""
    i, n = 0, len(b)
    while i < n:
        key, i = _varint(b, i)
        f, w = key >> 3, key & 7
        if w == 0:
            v, i = _varint(b, i)
        elif w == 2:
            ln, i = _varint(b, i)
            v = b[i:i + ln]
            i += ln
        elif w == 1:
            v = b[i:i + 8]
            i += 8
        elif w == 5:
            v = b[i:i + 4]
            i += 4
        else:
            return
        yield f, w, v


def _packed(b):
    out, i = [], 0
    while i < len(b):
        v, i = _varint(b, i)
        out.append(v)
    return out


def _value(b):
    for f, w, v in _fields(b):
        if f == 1:
            return v.decode('utf-8', 'replace')
        if f == 2:
            return struct.unpack('<f', v)[0]
        if f == 3:
            return struct.unpack('<d', v)[0]
        if f in (4, 5):
            return v
        if f == 6:
            return (v >> 1) ^ -(v & 1)
        if f == 7:
            return bool(v)
    return None


def _geometry(cmds):
    """The rings or lines of a feature, as lists of (x, y)."""
    parts, cur = [], []
    x = y = i = 0
    while i < len(cmds):
        c = cmds[i]
        i += 1
        op, count = c & 7, c >> 3
        if op == 1 or op == 2:
            for _ in range(count):
                dx, dy = cmds[i], cmds[i + 1]
                i += 2
                x += (dx >> 1) ^ -(dx & 1)
                y += (dy >> 1) ^ -(dy & 1)
                if op == 1:
                    if cur:
                        parts.append(cur)
                    cur = [(x, y)]
                else:
                    cur.append((x, y))
        elif op == 7:
            if cur:
                cur.append(cur[0])
    if cur:
        parts.append(cur)
    return parts


def decode(data):
    """{layer: [(type, properties, parts)]} and the layers' extent."""
    layers, extent = {}, 4096
    for f, w, lb in _fields(data):
        if f != 3:
            continue
        name, keys, values, feats = '', [], [], []
        for lf, lw, lv in _fields(lb):
            if lf == 1:
                name = lv.decode()
            elif lf == 2:
                feats.append(lv)
            elif lf == 3:
                keys.append(lv.decode('utf-8', 'replace'))
            elif lf == 4:
                values.append(_value(lv))
            elif lf == 5:
                extent = lv
        out = []
        for fb in feats:
            kind, tags, geom = 0, [], []
            for ff, fw, fv in _fields(fb):
                if ff == 2:
                    tags = _packed(fv)
                elif ff == 3:
                    kind = fv
                elif ff == 4:
                    geom = _packed(fv)
            props = {keys[tags[j]]: values[tags[j + 1]] for j in range(0, len(tags) - 1, 2)
                     if tags[j] < len(keys) and tags[j + 1] < len(values)}
            out.append((kind, props, geom))
        layers[name] = (out, extent)
    return layers


# ---- drawing ----

_archive = None


def available():
    return os.path.isfile(MAP)


def _font(size, bold=False):
    from PIL import ImageFont
    try:
        return ImageFont.truetype(FONTS[1 if bold else 0], size)
    except OSError:
        return ImageFont.load_default()


def render(z, x, y):
    """One square of the map as PNG bytes, drawn from the map on disk; None where it has nothing."""
    global _archive
    from PIL import Image, ImageDraw
    z, x, y = int(z), int(x), int(y)
    if not available():
        return None
    path = os.path.join(KEPT, str(z), str(x), '%d.png' % y)
    try:
        if time.time() - os.path.getmtime(path) < KEEP:
            with open(path, 'rb') as f:
                return f.read()
    except OSError:
        pass
    if _archive is None:
        _archive = _Archive(MAP)
    a = _archive
    # past the map's own detail, the square of its deepest zoom that holds this one, enlarged
    dz = max(0, z - a.maxz)
    pz, px, py = z - dz, x >> dz, y >> dz
    data = a.tile(pz, px, py)
    if data is None:
        return None
    layers = decode(data)
    W = SIZE * SS
    sub = 1 << dz
    ox, oy = (x - (px << dz)) * W, (y - (py << dz)) * W

    def pts(part, extent):
        k = W * sub / extent
        return [(p[0] * k - ox, p[1] * k - oy) for p in part]

    img = Image.new('RGB', (W, W), SEA)
    d = ImageDraw.Draw(img)
    scale = 2 ** (z - 16)          # widths are given at zoom 16

    def polys(layer, colour, edge=None, pick=None):
        feats, ext = layers.get(layer, ([], 4096))
        for kind, props, geom in feats:
            if kind != 3:
                continue
            c = pick(props) if pick else colour
            if not c:
                continue
            for ring in _geometry(geom):
                if len(ring) > 2:
                    d.polygon(pts(ring, ext), fill=c, outline=edge)

    polys('earth', LAND)
    polys('landcover', None, pick=lambda p: GREEN.get(p.get('kind')))
    polys('landuse', None, pick=lambda p: GREEN.get(p.get('kind')))
    polys('natural', None, pick=lambda p: GREEN.get(p.get('kind')))
    polys('water', SEA)
    # rivers and streams drawn as lines
    feats, ext = layers.get('water', ([], 4096))
    for kind, props, geom in feats:
        if kind == 2:
            wd = max(1, int((6 if props.get('kind') == 'river' else 2.5) * scale * SS))
            for line in _geometry(geom):
                d.line(pts(line, ext), fill=SEA, width=wd)
    if z >= 15:
        polys('buildings', BUILDING, edge=BUILDING_EDGE if z >= 17 else None)

    # roads: casings first, then fills, small roads under big ones
    feats, ext = layers.get('roads', ([], 4096))
    order = ['path', 'other', 'minor_road', 'major_road', 'highway']
    roads = [(order.index(p.get('kind')) if p.get('kind') in order else 1, p, geom) for kind, p, geom in feats if kind == 2]
    roads.sort(key=lambda r: r[0])
    width = {}
    for rank, p, geom in roads:
        fill, casing, w = ROAD.get(p.get('kind'), ROAD['other'])
        if p.get('kind') == 'minor_road' and z < 13:
            w *= 0.6
        width[id(p)] = max(1.0, w * scale * SS) if z >= 12 else max(1.0, w * 0.35 * SS)
    for rank, p, geom in roads:
        fill, casing, w = ROAD.get(p.get('kind'), ROAD['other'])
        if casing and z >= 13:
            wd = width[id(p)] + 2 * SS
            for line in _geometry(geom):
                d.line(pts(line, ext), fill=casing, width=int(wd), joint='curve')
    for rank, p, geom in roads:
        fill, casing, w = ROAD.get(p.get('kind'), ROAD['other'])
        for line in _geometry(geom):
            d.line(pts(line, ext), fill=fill, width=int(width[id(p)]), joint='curve')
    feats_t, ext_t = layers.get('transit', ([], 4096))
    for kind, p, geom in feats_t:
        if kind == 2 and p.get('kind') == 'rail':
            for line in _geometry(geom):
                d.line(pts(line, ext_t), fill=RAIL, width=max(1, SS))

    img = _labels(img, layers, z, pts, W, roads)
    img = img.resize((SIZE, SIZE), Image.LANCZOS)
    buf = io.BytesIO()
    img.save(buf, 'PNG', optimize=True)
    out = buf.getvalue()
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        with open(path + '.new', 'wb') as f:
            f.write(out)
        os.replace(path + '.new', path)
    except OSError:
        pass
    return out


def _text(d, xy, s, font, anchor='mm'):
    d.text(xy, s, font=font, fill=TEXT, anchor=anchor, stroke_width=2 * SS, stroke_fill=HALO)


def _labels(img, layers, z, pts, W, roads):
    """Street names along the street, where the whole name fits inside the square; place names
    (the same in the squares around, so a name cut by an edge joins up)."""
    from PIL import Image, ImageDraw
    d = ImageDraw.Draw(img)
    if z >= 15:
        font = _font(int((10 if z < 17 else 11) * SS))
        taken = []
        for rank, p, geom in sorted(roads, key=lambda r: -r[0]):
            name = p.get('name')
            if not name or p.get('kind') not in ('highway', 'major_road', 'minor_road', 'other'):
                continue
            tw = d.textlength(name, font=font)
            need = tw + 10 * SS
            best = None
            # a nearly straight stretch of the street as long as the name, nearest the middle
            for line in _geometry(geom):
                q = pts(line, layers['roads'][1])
                for i in range(len(q) - 1):
                    run, j = 0.0, i
                    while j < len(q) - 1 and run < need:
                        run += math.hypot(q[j + 1][0] - q[j][0], q[j + 1][1] - q[j][1])
                        j += 1
                    if run < need:
                        break
                    (x1, y1), (x2, y2) = q[i], q[j]
                    if math.hypot(x2 - x1, y2 - y1) < 0.96 * run:
                        continue
                    far = abs((x1 + x2) / 2 - W / 2) + abs((y1 + y2) / 2 - W / 2)
                    if not best or far < best[0]:
                        best = (far, x1, y1, x2, y2)
            if not best:
                continue
            far, x1, y1, x2, y2 = best
            cx, cy = (x1 + x2) / 2, (y1 + y2) / 2
            half = tw / 2 + 6 * SS
            if not (half < cx < W - half and half < cy < W - half):
                continue
            if any(abs(cx - tx) < half + h2 and abs(cy - ty) < 14 * SS for tx, ty, h2 in taken):
                continue
            taken.append((cx, cy, half))
            ang = math.degrees(math.atan2(y2 - y1, x2 - x1))
            if ang > 90:
                ang -= 180
            elif ang < -90:
                ang += 180
            box = int(tw + 12 * SS), int(font.size * 2)
            label = Image.new('RGBA', box, (0, 0, 0, 0))
            _text(ImageDraw.Draw(label), (box[0] / 2, box[1] / 2), name, font)
            label = label.rotate(-ang, expand=True, resample=Image.BICUBIC)
            img.paste(label, (int(cx - label.width / 2), int(cy - label.height / 2)), label)
    feats, ext = layers.get('places', ([], 4096))
    for kind, p, geom in feats:
        name = p.get('name')
        if kind != 1 or not name:
            continue
        k = p.get('kind')
        if k == 'neighbourhood' and z < 13:
            continue
        if k not in ('locality', 'neighbourhood', 'macrohood', 'region', 'country'):
            continue
        size = {'region': 13, 'country': 14, 'locality': 12 if z < 12 else 13, 'macrohood': 11, 'neighbourhood': 10}[k]
        if k == 'locality' and z < 9 and (p.get('population_rank') or 0) < 10:
            continue
        for part in _geometry(geom):
            for q in pts(part, ext):
                _text(d, q, name, _font(int(size * SS), bold=k in ('locality', 'region', 'country')))
    return img


if __name__ == '__main__':
    import sys
    z, x, y = map(int, sys.argv[1:4])
    t = time.time()
    png = render(z, x, y)
    with open(sys.argv[4], 'wb') as f:
        f.write(png or b'')
    print(json.dumps({'bytes': len(png or b''), 'seconds': round(time.time() - t, 2)}))
