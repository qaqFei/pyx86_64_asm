from __future__ import annotations

import ctypes
import weakref
import ctypes.wintypes as cwt
import struct
import platform
import typing

if platform.machine() not in {"AMD64", "x86_64"}:
    raise RuntimeError("This code only runs on x86_64 Windows.")

if platform.system() != "Windows":
    raise RuntimeError("This code only runs on Windows.")

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
PAGE_EXECUTE_READWRITE = 0x40
MEM_RELEASE = 0x8000

k32 = ctypes.windll.kernel32
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualFree.argtypes = (cwt.LPVOID, ctypes.c_size_t, cwt.DWORD)

class _ByteWriter:
    def __init__(self): self._data = bytearray()
    def u8(self, value: int): self._data.append(value & 0xff)
    def u16(self, value: int): self._data.extend(struct.pack("<H", value & 0xffff))
    def u32(self, value: int): self._data.extend(struct.pack("<I", value & 0xffffffff))
    def u64(self, value: int): self._data.extend(struct.pack("<Q", value & 0xffffffffffffffff))
    def i8(self, value: int): self._data.extend(struct.pack("<b", value))
    def i16(self, value: int): self._data.extend(struct.pack("<h", value))
    def i32(self, value: int): self._data.extend(struct.pack("<i", value))
    def i64(self, value: int): self._data.extend(struct.pack("<q", value))
    def get(self): return bytes(self._data)

class Reg:
    _cache: dict[str, Reg] = {}
    def __new__(cls, name: str):
        if name not in cls._cache:
            cls._cache[name] = super().__new__(cls)
        return cls._cache[name]
    def __init__(self, name: str): self._name = name
    def __str__(self): return self._name
    def __repr__(self): return self._name
    def __eq__(self, other): return type(self) == type(other) and self._name == other._name
    def __hash__(self): return hash(self._name)

eax = Reg("eax"); ebx = Reg("ebx"); ecx = Reg("ecx"); edx = Reg("edx")
esi = Reg("esi"); edi = Reg("edi"); ebp = Reg("ebp"); esp = Reg("esp")
eip = Reg("eip")
rax = Reg("rax"); rbx = Reg("rbx"); rcx = Reg("rcx"); rdx = Reg("rdx")
rsi = Reg("rsi"); rdi = Reg("rdi"); rbp = Reg("rbp"); rsp = Reg("rsp")
r8 = Reg("r8"); r9 = Reg("r9"); r10 = Reg("r10"); r11 = Reg("r11")
r12 = Reg("r12"); r13 = Reg("r13"); r14 = Reg("r14"); r15 = Reg("r15")
r8d = Reg("r8d"); r9d = Reg("r9d"); r10d = Reg("r10d"); r11d = Reg("r11d")
r12d = Reg("r12d"); r13d = Reg("r13d"); r14d = Reg("r14d"); r15d = Reg("r15d")
r8w = Reg("r8w"); r9w = Reg("r9w"); r10w = Reg("r10w"); r11w = Reg("r11w")
r12w = Reg("r12w"); r13w = Reg("r13w"); r14w = Reg("r14w"); r15w = Reg("r15w")
r8b = Reg("r8b"); r9b = Reg("r9b"); r10b = Reg("r10b"); r11b = Reg("r11b")
r12b = Reg("r12b"); r13b = Reg("r13b"); r14b = Reg("r14b"); r15b = Reg("r15b")
ax = Reg("ax"); bx = Reg("bx"); cx = Reg("cx"); dx = Reg("dx")
ah = Reg("ah"); bh = Reg("bh"); ch = Reg("ch"); dh = Reg("dh")
al = Reg("al"); bl = Reg("bl"); cl = Reg("cl"); dl = Reg("dl")
sp = Reg("sp"); bp = Reg("bp"); si = Reg("si"); di = Reg("di")
rip = Reg("rip")

class Mem:
    def __init__(self, base: Reg, offset: int = 0):
        self.base = base
        self.offset = offset
    def __str__(self): return f"[{self.base}+{self.offset}]"
    def __repr__(self): return f"[{self.base}+{self.offset}]"

Operand = Mem | Reg | int
OperandNoImm = Reg | Mem

def as_operandrs(value: str, alias: typing.Optional[dict[str, str]] = None) -> Operand|str:
    value = value.strip()
        
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1].replace("+", " ").split()
        if alias is not None:
            value[0] = alias.get(value[0], value[0])
            
        return Mem(Reg(value[0]), int(value[1]) if len(value) > 1 else 0)
    
    if alias is not None:
        value = alias.get(value, value)
        
    if value in Reg._cache:
        return Reg._cache[value]
    
    try:
        return int(value)
    except Exception:
        return value
    
class X86_64_ASM:
    def __init__(self):
        self._buf = _ByteWriter()
        self._labels: dict[str, int] = {}
        self._fixups: list[int] = []
        self._calls: dict[int, int] = {}
        self._jmps:  dict[int, int] = {}

    _64r = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"}
    _32r = {"eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"}
    _16r = {"ax","cx","dx","bx","sp","bp","si","di","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"}
    _8r = {"al","cl","dl","bl","ah","ch","dh","bh","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"}
    
    def _reg_size(self, r: Reg) -> int:
        name = r._name
        if name in self._64r: return 64
        if name.endswith("d"): return 32
        if name.endswith("w"): return 16
        if name.endswith("b"): return 8
        if name in {"eax","ecx","edx","ebx","esp","ebp","esi","edi"}: return 32
        if name in {"ax","cx","dx","bx","sp","bp","si","di"}: return 16
        if name in {"al","cl","dl","bl","ah","ch","dh","bh"}: return 8
        raise ValueError(f"unknown reg: {name}")

    def _reg_idx(self, r: Reg) -> int:
        name = r._name
        map64 = {"rax":0,"rcx":1,"rdx":2,"rbx":3,"rsp":4,"rbp":5,"rsi":6,"rdi":7,"r8":8,"r9":9,"r10":10,"r11":11,"r12":12,"r13":13,"r14":14,"r15":15}
        map32 = {"eax":0,"ecx":1,"edx":2,"ebx":3,"esp":4,"ebp":5,"esi":6,"edi":7,"r8d":8,"r9d":9,"r10d":10,"r11d":11,"r12d":12,"r13d":13,"r14d":14,"r15d":15}
        map16 = {"ax":0,"cx":1,"dx":2,"bx":3,"sp":4,"bp":5,"si":6,"di":7,"r8w":8,"r9w":9,"r10w":10,"r11w":11,"r12w":12,"r13w":13,"r14w":14,"r15w":15}
        map8 = {"al":0,"cl":1,"dl":2,"bl":3,"ah":4,"ch":5,"dh":6,"bh":7,"r8b":8,"r9b":9,"r10b":10,"r11b":11,"r12b":12,"r13b":13,"r14b":14,"r15b":15}
        if name in map64: return map64[name]
        if name in map32: return map32[name]
        if name in map16: return map16[name]
        if name in map8: return map8[name]
        raise ValueError(f"unknown reg: {name}")

    def _rex_b(self, reg: Reg) -> int:
        name = reg._name
        if name.startswith(tuple(f"r{n}" for n in range(8, 16))): return 0x41
        return 0

    def _encode_rex_rr(self, w: int, src: Reg, dst: Reg) -> bytes:
        src_idx = self._reg_idx(src)
        dst_idx = self._reg_idx(dst)
        rex = 0x40 | ((w & 1) << 3) | ((src_idx >> 3) << 2) | ((dst_idx >> 3) << 0)
        return bytes([rex]) if rex != 0x40 else b""

    def _encode_rex_r(self, w: int, r: Reg) -> bytes:
        idx = self._reg_idx(r)
        rex = 0x40 | ((w & 1) << 3) | ((idx >> 3) << 0)
        return bytes([rex]) if rex != 0x40 else b""

    def _modrm_rr(self, src: Reg, dst: Reg) -> bytes:
        src_idx = self._reg_idx(src)
        dst_idx = self._reg_idx(dst)
        return bytes([0xC0 | (src_idx << 3) | dst_idx])

    def _modrm_r(self, r: Reg) -> bytes:
        return bytes([0xC0 | (self._reg_idx(r) & 7)])

    def _modrm_rm(self, base: Reg, dst: Reg) -> int:
        return 0x05 | (self._reg_idx(dst) << 3) | (self._reg_idx(base) << 0)

    def _modrm_mem(self, base: Reg, dst: Reg) -> int:
        if base == rip:
            return 0x05 | (self._reg_idx(dst) << 3)
        return 0x00 | (self._reg_idx(dst) << 3) | (self._reg_idx(base) & 7)
    
    def _encode_sib(self, index: Reg | None, scale: int, base: Reg) -> int:
        sc = {1: 0, 2: 1, 4: 2, 8: 3}.get(scale, 0)
        idx = 0x4 if index is None else self._reg_idx(index) & 7
        bas = self._reg_idx(base) & 7
        return (sc << 6) | (idx << 3) | bas
    
    def mov(self, a: Operand, b: Operand):
        typ = type(a), type(b)
        if typ == (Reg, Reg): return self._mov_reg_reg(a, b)
        if typ == (Reg, int): return self._mov_reg_imm(a, b)
        if typ == (Reg, Mem): return self._mov_reg_mem(a, b)
        if typ == (Mem, Reg): return self._mov_mem_reg(a, b)
        if typ == (Mem, int): return self._mov_mem_imm(a, b)
        raise TypeError(f"Invalid operands: {a}, {b}")

    def _mov_reg_mem(self, dst: Reg, src: Mem):
        w = 1 if self._reg_size(dst) == 64 else 0
        rex = self._encode_rex_rr(w, src.base, dst)
        self._buf.u8(rex[0] if rex else 0x40)
        self._buf.u8(0x8B)
        self._buf.u8(self._modrm_mem(src.base, dst))
        if src.base == rip:
            self._buf.u32(src.offset)
        else:
            if src.offset != 0:
                self._buf.u32(src.offset)
        return self

    def _mov_mem_reg(self, dst: Mem, src: Reg):
        w = 1 if self._reg_size(src) == 64 else 0
        rex = self._encode_rex_rr(w, src, dst.base)
        self._buf.u8(rex[0] if rex else 0x40)
        self._buf.u8(0x89)
        self._buf.u8(self._modrm_mem(dst.base, src))
        if dst.base == rip:
            self._buf.u32(dst.offset)
        else:
            if dst.offset != 0:
                self._buf.u32(dst.offset)
        return self

    def _mov_mem_imm(self, dst: Mem, imm: int):
        rex = self._encode_rex_r(0, dst.base)
        if rex: self._buf.u8(rex[0])
        self._buf.u8(0xC7)
        self._buf.u8(self._modrm_mem(dst.base, eax))
        if dst.base == rip:
            self._buf.u32(dst.offset)
        else:
            if dst.offset != 0:
                self._buf.u32(dst.offset)
        self._buf.u32(imm & 0xFFFFFFFF)
        return self
    
    def _mov_reg_reg(self, dst: Reg, src: Reg):
        def do(regs: set[str], bit: int):
            if dst._name in regs:
                if src._name not in regs: raise ValueError(f"{bit}-bit mov reg,reg size mismatch")
                code = self._encode_rex_rr(bit == 64, src, dst) + b"\x89" + self._modrm_rr(src, dst)
                self._buf.u64(0)
                self._buf._data[-bit//8:] = code
                return True
            
            return False
        
        if do(self._64r, 64): return self
        if do(self._32r, 32): return self
        if do(self._16r, 16): return self
        if do(self._8r, 8): return self

    def _mov_reg_imm(self, dst: Reg, imm: int):
        d = dst._name

        if d in self._64r:
            if d == "rax": self._buf.u8(0x48); self._buf.u8(0xB8); self._buf.u64(imm); return self
            self._buf.u8(0x48 | self._rex_b(dst)); self._buf.u8(0xC7)
            self._buf.u8(0xC0 | (self._reg_idx(dst) & 7)); self._buf.u32(imm); return self
            
        if d in self._32r:
            if d == "eax": self._buf.u8(0xB8); self._buf.u32(imm); return self
            rex = self._encode_rex_r(0, dst)
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xC7); self._buf.u8(0xC0 | (self._reg_idx(dst) & 7)); self._buf.u32(imm); return self
            
        if d in self._16r:
            self._buf.u8(0x66)
            if d == "ax": self._buf.u8(0xB8); self._buf.u16(imm); return self
            rex = self._encode_rex_r(0, dst)
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xC7); self._buf.u8(0xC0 | (self._reg_idx(dst) & 7)); self._buf.u16(imm); return self
            
        if d in self._8r:
            if d == "al": self._buf.u8(0xB0); self._buf.u8(imm); return self
            if d in {"ah","ch","dh","bh"}:
                base = {"ah":0xB4,"ch":0xB5,"dh":0xB6,"bh":0xB7}[d]
                self._buf.u8(base); self._buf.u8(imm); return self
            rex = self._encode_rex_r(0, dst)
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xB0 | (self._reg_idx(dst) & 7)); self._buf.u8(imm); return self
            
        raise ValueError(f"unsupported reg-imm mov: {dst} = {imm}")

    def add(self, a: Operand, b: Operand): return self._alu2(a, b, 0x00, 0x81, 0x83, ext=0)
    def sub(self, a: Operand, b: Operand): return self._alu2(a, b, 0x28, 0x81, 0x83, ext=5)
    def and_(self, a: Operand, b: Operand): return self._alu2(a, b, 0x20, 0x81, 0x83, ext=4)
    def or_(self, a: Operand, b: Operand): return self._alu2(a, b, 0x08, 0x81, 0x83, ext=1)
    def xor(self, a: Operand, b: Operand): return self._alu2(a, b, 0x30, 0x81, 0x83, ext=6)
    def cmp(self, a: Operand, b: Operand): return self._alu2(a, b, 0x38, 0x81, 0x83, ext=7)

    def _alu2(self, dst: Reg, src: Operand, base: int, op_ext: int, imm8_op: int, *, ext: int):
        if isinstance(src, Reg):
            w = 1 if self._reg_size(dst) == 64 else 0
            rex = self._encode_rex_rr(w, src, dst)
            self._buf.u8(rex[0] if rex else 0x40)
            self._buf.u8(base | 0x01)
            self._buf.u8(self._modrm_rr(src, dst)[0])
            return self
        
        if isinstance(src, int):
            sz = self._reg_size(dst)
            w = 1 if sz == 64 else 0
            rex = self._encode_rex_r(w, dst)
            if rex: self._buf.u8(rex[0])
            if -128 <= src <= 127 and sz != 16:
                self._buf.u8(imm8_op)
                self._buf.u8(self._modrm_r(dst)[0] | (ext << 3))
                self._buf.u8(src & 0xFF)
            else:
                self._buf.u8(op_ext)
                self._buf.u8(self._modrm_r(dst)[0] | (ext << 3))
                if sz == 16: self._buf.u16(src & 0xFFFF)
                else: self._buf.u32(src & 0xFFFFFFFF)
            return self
        
        if isinstance(dst, Mem) and isinstance(src, Reg):
            w = 1 if self._reg_size(src) == 64 else 0
            rex = self._encode_rex_rr(w, src, dst.base)
            self._buf.u8(rex[0] if rex else 0x40)
            self._buf.u8(base | 0x02)
            self._buf.u8(self._modrm_mem(dst.base, src))
            if dst.base == rip:
                self._buf.u32(dst.offset)
            else:
                if dst.offset != 0:
                    self._buf.u32(dst.offset)
            return self
        
        if isinstance(dst, Reg) and isinstance(src, Mem):
            w = 1 if self._reg_size(dst) == 64 else 0
            rex = self._encode_rex_rr(w, src.base, dst)
            self._buf.u8(rex[0] if rex else 0x40)
            self._buf.u8(base | 0x00)
            self._buf.u8(self._modrm_mem(src.base, dst))
            if src.base == rip:
                self._buf.u32(src.offset)
            else:
                if src.offset != 0:
                    self._buf.u32(src.offset)
            return self
        
        raise TypeError(f"Invalid operands: {dst}, {src}")

    def inc(self, dst: OperandNoImm):
        if isinstance(dst, Reg):
            w = 1 if self._reg_size(dst) == 64 else 0
            rex = self._encode_rex_r(w, dst)
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_r(dst)[0] | 0)
            return self
        
        if isinstance(dst, Mem):
            rex = self._encode_rex_r(1, dst.base) if dst.base._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_mem(dst.base, eax) | 0)
            if dst.base._name == "rip":
                self._buf.u32(dst.offset)
            else:
                if dst.offset != 0:
                    self._buf.u32(dst.offset)
            return self
        
        raise TypeError(f"inc: unsupported operand {type(dst)}")

    def dec(self, dst: OperandNoImm):
        if isinstance(dst, Reg):
            w = 1 if self._reg_size(dst) == 64 else 0
            rex = self._encode_rex_r(w, dst)
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_r(dst)[0] | 1)
            return self
        
        if isinstance(dst, Mem):
            rex = self._encode_rex_r(1, dst.base) if dst.base._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_mem(dst.base, eax) | 1)
            if dst.base._name == "rip":
                self._buf.u32(dst.offset)
            else:
                if dst.offset != 0:
                    self._buf.u32(dst.offset)
            return self
        
        raise TypeError(f"dec: unsupported operand {type(dst)}")
    
    def not_(self, dst: Operand):
        if isinstance(dst, Reg):
            w = 1 if self._reg_size(dst) == 64 else 0
            rex = self._encode_rex_r(w, dst)
            self._buf.u8(rex[0] if rex else 0x40)
            self._buf.u8(0xF7)
            self._buf.u8(self._modrm_r(dst)[0] | 2)
            return self
        
        if isinstance(dst, Mem):
            rex = self._encode_rex_r(1, dst.base) if dst.base._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xF7)
            self._buf.u8(self._modrm_mem(dst.base, eax) | 2)
            if dst.base._name == "rip":
                self._buf.u32(dst.offset)
            else:
                if dst.offset != 0:
                    self._buf.u32(dst.offset)
            return self
        
        raise TypeError(f"not_: unsupported operand {type(dst)}")

    def _rel32(self, op: int, label: str):
        self._buf.u8(op)
        self._fixups.append(len(self._buf._data))
        self._buf.u32(0)
        key = len(self._buf._data) - 4
        self._jmps[key] = label
        return self

    def je(self, label: str): self._buf.u8(0x0F); return self._rel32(0x84, label)
    def jne(self, label: str): self._buf.u8(0x0F); return self._rel32(0x85, label)
    def jl(self, label: str): self._buf.u8(0x0F); return self._rel32(0x8C, label)
    def jge(self, label: str): self._buf.u8(0x0F); return self._rel32(0x8D, label)
    def jle(self, label: str): self._buf.u8(0x0F); return self._rel32(0x8E, label)
    def jg(self, label: str): self._buf.u8(0x0F); return self._rel32(0x8F, label)
    def jb(self, label: str): self._buf.u8(0x0F); return self._rel32(0x82, label)
    def jae(self, label: str): self._buf.u8(0x0F); return self._rel32(0x83, label)
    
    def loop(self, label: str):
        self._buf.u8(0xE2)
        self._fixups.append(len(self._buf._data))
        self._buf.u32(0)
        key = len(self._buf._data) - 4
        self._jmps[key] = label
        return self
    
    def shl(self, dst: Reg, imm: int): return self._shift(dst, imm, 4)
    def shr(self, dst: Reg, imm: int): return self._shift(dst, imm, 5)
    def _shift(self, dst: Reg, imm: int, op: int):
        w = 1 if self._reg_size(dst) == 64 else 0
        rex = self._encode_rex_r(w, dst)
        self._buf.u8(rex[0] if rex else 0x40)
        if imm == 1:
            self._buf.u8(0xD1)
            self._buf.u8(self._modrm_r(dst)[0] | op)
        else:
            self._buf.u8(0xC1)
            self._buf.u8(self._modrm_r(dst)[0] | op)
            self._buf.u8(imm & 0xFF)
        return self

    def lea(self, dst: Reg, ptr: Mem):
        rex = self._encode_rex_rr(1, ptr.base, dst)
        self._buf.u8(rex[0] if rex else 0x40)
        self._buf.u8(0x8D)
        self._buf.u8(self._modrm_mem(ptr.base, dst))
        if ptr.base._name == "rip":
            self._buf.u32(ptr.offset)
        else:
            if ptr.offset != 0:
                self._buf.u32(ptr.offset)
        return self

    def push(self, src: Operand):
        if isinstance(src, int):
            if -128 <= src <= 127:
                self._buf.u8(0x6A); self._buf.u8(src & 0xFF)
            else:
                self._buf.u8(0x68); self._buf.u32(src & 0xFFFFFFFF)
            return self
        
        if isinstance(src, Reg):
            idx = self._reg_idx(src)
            if src._name in self._64r: self._buf.u8(0x50 | (idx & 0xF))
            else: self._buf.u8(0x50 | (idx & 7))
            return self
        
        if isinstance(src, Mem):
            rex = self._encode_rex_r(1, src.base) if src.base._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_mem(src.base, eax) | 6)
            if src.base._name == "rip":
                self._buf.u32(src.offset)
            else:
                if src.offset != 0:
                    self._buf.u32(src.offset)
            return self
        
        raise TypeError(f"push: unsupported operand type {type(src)}")

    def pop(self, dst: Reg):
        idx = self._reg_idx(dst)
        if dst._name in self._64r: self._buf.u8(0x58 | (idx & 0xF))
        else: self._buf.u8(0x58 | (idx & 7))
        return self

    def call(self, target: Operand):
        if isinstance(target, int):
            self._buf.u8(0xE8)
            self._fixups.append(len(self._buf._data))
            self._buf.u32(0)
            self._calls[len(self._buf._data)-4] = target
        elif isinstance(target, Reg):
            rex = self._encode_rex_r(1, target) if target._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_r(target)[0] | 2)
        else: raise TypeError(f"call: unsupported target type {type(target)}")
        return self

    def jmp(self, target: Operand | str):
        if isinstance(target, int):
            self._buf.u8(0xE9)
            self._fixups.append(len(self._buf._data))
            self._buf.u32(0)
            self._jmps[len(self._buf._data)-4] = target
        elif isinstance(target, Reg):
            rex = self._encode_rex_r(1, target) if target._name in self._64r else b""
            if rex: self._buf.u8(rex[0])
            self._buf.u8(0xFF)
            self._buf.u8(self._modrm_r(target)[0] | 4)
        elif isinstance(target, str):
            self._buf.u8(0xE9)
            self._fixups.append(len(self._buf._data))
            self._buf.u32(0)
            key = len(self._buf._data) - 4
            self._jmps[key] = target
        else:
            raise TypeError(f"jmp: unsupported target type {type(target)}")
        return self

    def label(self, name: str):
        self._labels[name] = len(self._buf._data)
        return self

    def ret(self):
        self._buf.u8(0xC3)
        return self
    
    def compile(self, rawasm: str):
        opra = {}
        
        for line in rawasm.replace(",", " ").splitlines():
            line = line.strip()
            if ";" in line: line = line.split(";")[0]
            if not line: continue
            
            if line.startswith("#"):
                parts = line[1:].split()
                if not parts:
                    raise SyntaxError(f"Invalid directive: {line}")
                
                match parts[0]:
                    case "opra": opra[parts[1]] = parts[2]
                    case _: raise SyntaxError(f"Invalid directive: {line}")
                
                continue
                
            if line.endswith(":"):
                self.label(line[:-1])
                continue
            
            parts = line.split()
            match parts[0]:
                case "mov": self.mov(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "add": self.add(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "sub": self.sub(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "and": self.and_(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "or": self.or_(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "xor": self.xor(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "cmp": self.cmp(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "inc": self.inc(as_operandrs(parts[1], opra))
                case "dec": self.dec(as_operandrs(parts[1], opra))
                case "not": self.not_(as_operandrs(parts[1], opra))
                case "je": self.je(parts[1])
                case "jne": self.jne(parts[1])
                case "jl": self.jl(parts[1])
                case "jge": self.jge(parts[1])
                case "jle": self.jle(parts[1])
                case "jg": self.jg(parts[1])
                case "jb": self.jb(parts[1])
                case "jae": self.jae(parts[1])
                case "loop": self.loop(parts[1])
                case "shl": self.shl(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "shr": self.shr(as_operandrs(parts[1], opra), as_operandrs(parts[2], opra))
                case "lea": self.lea(as_operandrs(parts[1], opra), (as_operandrs(parts[2], opra), as_operandrs(parts[3], opra)))
                case "push": self.push(as_operandrs(parts[1], opra))
                case "pop": self.pop(as_operandrs(parts[1], opra))
                case "call": self.call(as_operandrs(parts[1], opra))
                case "jmp": self.jmp(as_operandrs(parts[1], opra))
                case "__label": self.label(parts[1])
                case "ret": self.ret()
                case _: raise ValueError(f"unknown instruction {parts[0]}")
    
    def make_func(self, argtypes=None, restype=ctypes.c_int):
        if argtypes is None:
            argtypes = []

        asm = bytearray(self._buf.get())

        labels = self._labels

        for off in self._fixups:
            slot = off
            if slot in self._jmps:
                target = self._jmps[slot]
                if isinstance(target, str):
                    if target not in labels:
                        raise ValueError(f"undefined label '{target}'")
                    tgt_offset = labels[target]
                else:
                    tgt_offset = target
                rel = tgt_offset - (slot + 4)
                struct.pack_into("<i", asm, slot, rel)
                
        size = len(asm)
        addr = k32.VirtualAlloc(0, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if not addr:
            raise ctypes.WinError()
        ctypes.memmove(addr, ctypes.c_char_p(bytes(asm)), size)

        f = ctypes.cast(addr, ctypes.CFUNCTYPE(restype, *argtypes))
        f.argtypes = argtypes
        weakref.finalize(f, k32.VirtualFree, addr, 0, MEM_RELEASE)
        return f
    
    def run(self, argtypes=None, restype=ctypes.c_int, *args):
        return self.make_func(argtypes, restype)(*args)

def spwan_fibonacci() -> typing.Callable[[int], int]:
    asm = X86_64_ASM()
    asm.compile("""
#opra n rcx
#opra a rax
#opra b rbx
#opra c rdx
#opra i rdi

cmp n, 2
jl fastret
jmp main

fastret:
    mov rax, n
    ret

main:
    mov i, n
    mov a, 0
    mov b, 1

    loop:
        mov c, a
        mov a, b
        add b, c
        
        sub i, 1
        cmp i, 1
        je out
        jmp loop
    
    out:
        mov rax, b
        ret
""")
    
    return asm.make_func([ctypes.c_int64], ctypes.c_int64)

fibonacci = spwan_fibonacci()

__all__ = (
    "Reg", *Reg._cache.keys(), "Mem",
    "Operand", "OperandNoImm",
    "as_operandrs",
    "X86_64_ASM",
    "fibonacci"
)

if __name__ == "__main__":
    print(fibonacci(92))
