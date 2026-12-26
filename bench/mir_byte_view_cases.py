"""Byte readers and length facts tied to the selected view."""

SOURCE = """
view_u32(s const []byte,i uint) uint:
 if i>s.len || s.len-i<4: return 0
 (s[i] as uint)|((s[i+1] as uint)<<8)|((s[i+2] as uint)<<16)|((s[i+3] as uint)<<24)

byte_at(s const []byte,i uint) uint: s[i] as uint

view_pick(a,b const []byte,i uint,second bool) uint:
 s const []byte=a
 if second: s=b
 if i>=s.len: return 0
 s.len+byte_at(i=i,s=s)

view_other(a,b const []byte,i uint) uint:
 if i>=a.len: return 0
 byte_at(b,i)

byte_scan(s const []byte,i,end uint) uint:
 while i<end && (s[i]=='@'||s[i]=='!'): i++
 i

byte_equal(a,b const []byte,i,d uint) bool: a[i]==b[1/d]
byte_members(s const []byte,i uint) bool: s[i] in '!',17,255
byte_chain(s const []byte,i uint) bool: 0<s[i]<=128
"""

UNSUPPORTED = (
    "mutable_bytes(s bytes) uint: s.len\n",
    "mutable_slice(s []byte) uint: s.len\n",
    "signed_byte(s const []i8) uint: s.len\n",
    "wide_slice(s const []word) uint: s.len\n",
    "view_identity(a,b const []byte) bool uses mem: a.ptr==b.ptr\n",
    "view_equal(a,b const []byte) bool: a==b\n",
    "optional_byte(s const []byte,i uint) bool: s?[i]!=none\n",
    "return_view(s const []byte) const []byte: s\n",
    "default_view() uint { s const []byte; s.len }\n",
    "byte_add(s const []byte,i uint) bool: s[i]+1==0\n",
)


def expected(data, mask, first):
    views = (data, b"")
    for i in (*range(len(data) + 2), 1 << 63, mask):
        for v, view in enumerate(views):
            chunk = view[i:i + 4]
            yield first, (v, i), 0, int.from_bytes(chunk, "little") if len(chunk) == 4 else 0
            yield first + 1, (v, i), int(i >= len(view)), view[i] if i < len(view) else 0
            for w, other in enumerate(views):
                for second, chosen in enumerate((view, other)):
                    value = len(chosen) + chosen[i] if i < len(chosen) else 0
                    yield first + 2, (v, w, i, second), 0, value
                if i >= len(view):
                    yield first + 3, (v, w, i), 0, 0
                else:
                    yield first + 3, (v, w, i), int(i >= len(other)), other[i] if i < len(other) else 0

            for end in (0, len(data), len(data) + 1, mask):
                j = i
                while j < end and j < len(view) and view[j] in (64, 33):
                    j += 1
                status = int(j < end and j >= len(view))
                yield first + 4, (v, i, end), status, 0 if status else j
            for w, other in enumerate(views):
                for d in (0, 1, 2, mask):
                    status = 1 if i >= len(view) else 2 if not d else int(1 // d >= len(other))
                    result = 0 if status else int(view[i] == other[1 // d])
                    yield first + 5, (v, w, i, d), status, result
            valid = i < len(view)
            yield first + 6, (v, i), int(not valid), int(valid and view[i] in (33, 17, 255))
            yield first + 7, (v, i), int(not valid), int(valid and 0 < view[i] <= 128)
