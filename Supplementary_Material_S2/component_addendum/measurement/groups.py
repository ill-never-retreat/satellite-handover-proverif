"""Small OpenSSL EC adapter for the two explicitly specified benchmark groups."""
import ctypes as ct
import ctypes.util
import os
from contextlib import ExitStack, contextmanager
from pathlib import Path
from shutil import which

PTR, INT, SIZE = ct.c_void_p, ct.c_int, ct.c_size_t


def library():
    provided = os.getenv("CEE_LIBCRYPTO")
    if provided:
        return ct.CDLL(provided)
    openssl = which("openssl")
    nearby = Path(openssl).parent if openssl else Path(".")
    for p in sorted(nearby.glob("libcrypto*.dll")):
        if p.is_file():
            return ct.CDLL(str(p))
    return ct.CDLL(ctypes.util.find_library("crypto") or "libcrypto.so")


lib = library()


def interface(name, result, *args):
    f = getattr(lib, name)
    f.restype, f.argtypes = result, list(args)
    return f


newctx = interface("BN_CTX_new", PTR)
newbn = interface("BN_bin2bn", PTR, ct.c_char_p, INT, PTR)
freebn = interface("BN_free", None, PTR)
ctx = newctx()
named = interface("EC_GROUP_new_by_curve_name", PTR, INT)
nid = interface("OBJ_txt2nid", INT, ct.c_char_p)
custom = interface("EC_GROUP_new_curve_GFp", PTR, PTR, PTR, PTR, PTR)
group_check = interface("EC_GROUP_check", INT, PTR, PTR)
generator = interface("EC_GROUP_set_generator", INT, PTR, PTR, PTR, PTR)
basepoint = interface("EC_GROUP_get0_generator", PTR, PTR)
newpt = interface("EC_POINT_new", PTR, PTR)
freept = interface("EC_POINT_free", None, PTR)
loadpt = interface("EC_POINT_oct2point", INT, PTR, PTR, ct.c_char_p, SIZE, PTR)
savept = interface("EC_POINT_point2oct", SIZE, PTR, PTR, INT, ct.c_void_p, SIZE, PTR)
mulpt = interface("EC_POINT_mul", INT, PTR, PTR, PTR, PTR, PTR, PTR)
addpt = interface("EC_POINT_add", INT, PTR, PTR, PTR, PTR, PTR)
openssl_version = interface("OpenSSL_version", ct.c_char_p, INT)(0).decode()


@contextmanager
def bn(x):
    raw = x.to_bytes(max(1, (x.bit_length()+7)//8), "big")
    b = newbn(raw, len(raw), None)
    if not b:
        raise MemoryError("BIGNUM")
    try:
        yield b
    finally:
        freebn(b)


class Curve:
    def __init__(self, group, size, order):
        self.group, self.size, self.n = group, size, order

    @contextmanager
    def point(self, raw=None):
        target = newpt(self.group)
        if not target:
            raise MemoryError("EC_POINT")
        try:
            if raw is not None:
                data = b"\x04" + raw
                if len(raw) != 2*self.size or loadpt(self.group, target, data, len(data), ctx) != 1:
                    raise ValueError("point encoding")
            yield target
        finally:
            freept(target)

    def encoded(self, target):
        out = ct.create_string_buffer(1 + 2*self.size)
        length = savept(self.group, target, 4, out, len(out), ctx)
        if length != len(out):
            raise ValueError("non-affine output")
        return out.raw[1:]

    def mul(self, k, point=None):
        with ExitStack() as s:
            scalar = s.enter_context(bn(k))
            result = s.enter_context(self.point())
            if point is None:
                ok = mulpt(self.group, result, scalar, None, None, ctx)
            else:
                operand = s.enter_context(self.point(point))
                ok = mulpt(self.group, result, None, operand, scalar, ctx)
            if ok != 1:
                raise ArithmeticError("curve multiplication")
            return self.encoded(result)

    def add(self, left, right):
        with self.point(left) as a, self.point(right) as b, self.point() as result:
            if addpt(self.group, result, a, b, ctx) != 1:
                raise ArithmeticError("curve addition")
            return self.encoded(result)


A = Curve(named(nid(b"brainpoolP160r1")), 20, int("e95e4a5f737059dc60df5991d45029409e60fc09", 16))
# 512-bit field and 160-bit prime-order subgroup. E: y^2=x^3+x, p=3 mod 4,
# hence #E=p+1. A reproducible generator is obtained by cofactor clearing.
FIELD = 6703903964971298549787012499102923063739682910296196688861780721860882015036773488400937149083451713845094850479931361232331019993865023329650659616096363
ORDER = 730750818665451621361119245571504901405976559617
assert (FIELD+1) % ORDER == 0
is_prime = interface("BN_is_prime_ex", INT, PTR, INT, PTR, PTR)
with bn(FIELD) as p, bn(ORDER) as q:
    assert is_prime(p,64,ctx,None) == is_prime(q,64,ctx,None) == 1
with bn(FIELD) as p, bn(1) as a, bn(0) as b:
    L = Curve(custom(p, a, b, ctx), 64, ORDER)
for x in range(2, 1000):
    rhs = (x**3+x) % FIELD
    y = pow(rhs, (FIELD+1)//4, FIELD)
    if y*y % FIELD == rhs:
        try:
            g = L.mul((FIELD+1)//ORDER, x.to_bytes(64,"big")+y.to_bytes(64,"big"))
            break
        except ValueError:
            continue
else:
    raise ArithmeticError("subgroup generator")
with L.point(g) as gen, bn(ORDER) as q, bn((FIELD+1)//ORDER) as h:
    assert generator(L.group,gen,q,h) == 1
assert group_check(A.group,ctx) == group_check(L.group,ctx) == 1
