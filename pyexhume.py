#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
PYEXHUME 1.0 — reverse d'exécutables Python (.exe Windows / ELF Linux / .zip / .pyc)

Ce que fait l'outil (100 % statique : RIEN du binaire analysé n'est jamais exécuté) :
  1. Identifie le packer (PyInstaller, cx_Freeze, py2exe, Nuitka, PyArmor, PyOxidizer...)
  2. Extrait l'archive PyInstaller (CArchive + PYZ) avec protection anti path-traversal
  3. Reconstruit des .pyc valides (en-têtes recalculés pour la bonne version de Python)
  4. Décompile via pycdc / decompyle3 / uncompyle6 si présents, sinon :
       - squelette .py reconstruit par un lecteur marshal maison (indépendant de la version)
       - désassemblage xdis si disponible
  5. "Pèle" les couches d'obfuscation simples (base64/zlib/gzip/bz2/lzma/hex/marshal) sans exec()
  6. Extrait les IOC (URL, IP, webhooks, tokens, clés de registre...) et note les comportements
  7. Génère un rapport HTML autonome + JSON

Usage :
  python pyexhume.py echantillon.exe -o sortie/
  python pyexhume.py echantillon.exe --list
  python pyexhume.py --setup          # installe uncompyle6/decompyle3/xdis + compile pycdc
"""
from __future__ import annotations

import argparse
import base64
import binascii
import bz2
import collections
import concurrent.futures as cf
import datetime
import gzip
import hashlib
import html
import json
import lzma
import math
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0"

# ══════════════════════════════════════════════════════════════════════════════
#  Affichage
# ══════════════════════════════════════════════════════════════════════════════
if os.name == "nt":
    os.system("")  # active les séquences ANSI sous Windows 10+

_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
QUIET = False


def _c(code):
    return lambda s: f"\x1b[{code}m{s}\x1b[0m" if _COLOR else str(s)


red, green, yellow, blue, magenta, cyan, dim, bold = (_c(c) for c in (31, 32, 33, 34, 35, 36, 2, 1))


def log(msg=""):
    if not QUIET:
        print(msg)


def good(m): log(f"{green('[+]')} {m}")
def info(m): log(f"{cyan('[*]')} {m}")
def warn(m): log(f"{yellow('[!]')} {m}")
def bad(m): log(f"{red('[-]')} {m}")


BANNER = r"""
 ____  _  _  ____  _  _  _   _  _  _  __  __  ____
(  _ \( \/ )( ___)( \/ )( )_( )( )( )(  \/  )( ___)
 )___/ \  /  )__)  )  (  ) _ (  )(__)(  )    (  )__)
(__)   (__) (____)(_/\_)(_) (_)(______)(_/\/\_)(____)
   reverse d'exécutables Python — analyse 100 % statique
"""

# ══════════════════════════════════════════════════════════════════════════════
#  Utilitaires
# ══════════════════════════════════════════════════════════════════════════════


def human(n: int) -> str:
    for u in ("o", "Ko", "Mo", "Go"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "o" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} To"


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values())


def safe_join(base: Path, name: str) -> Path:
    """Chemin de sortie garanti à l'intérieur de `base` (échantillon = hostile)."""
    parts = []
    for p in re.split(r"[\\/]+", name):
        p = p.replace(":", "_").replace("\0", "")
        if p in ("", ".", ".."):
            continue
        parts.append(p[:120])
    dest = base.joinpath(*(parts or ["_unnamed"]))
    rb, rd = base.resolve(), dest.resolve()
    if rb != rd and rb not in rd.parents:
        raise ValueError(f"chemin suspect refusé: {name!r}")
    return dest


def write(path: Path, data: bytes | str):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8", errors="replace")
    else:
        path.write_bytes(data)


def file_hashes(data) -> dict:
    h = {k: hashlib.new(k) for k in ("md5", "sha1", "sha256")}
    for i in range(0, len(data), 1 << 22):
        chunk = bytes(data[i:i + (1 << 22)])
        for x in h.values():
            x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


# ══════════════════════════════════════════════════════════════════════════════
#  Versions de Python / en-têtes .pyc
# ══════════════════════════════════════════════════════════════════════════════
PYC_MAGIC = {(2, 7): 62211, (3, 3): 3230, (3, 4): 3310, (3, 5): 3351, (3, 6): 3379,
             (3, 7): 3394, (3, 8): 3413, (3, 9): 3425, (3, 10): 3439, (3, 11): 3495,
             (3, 12): 3531, (3, 13): 3571, (3, 14): 3627}
_RANGES = [(3600, (3, 14)), (3550, (3, 13)), (3500, (3, 12)), (3450, (3, 11)), (3430, (3, 10)),
           (3420, (3, 9)), (3400, (3, 8)), (3390, (3, 7)), (3360, (3, 6)), (3320, (3, 5)),
           (3250, (3, 4)), (3190, (3, 3))]


def magic_to_version(b2: bytes):
    if len(b2) < 2:
        return None
    n = struct.unpack("<H", b2[:2])[0]
    if n >= 20000:
        return (2, 7)
    for lo, v in _RANGES:
        if n >= lo:
            return v
    return None


def magic_bytes(ver) -> bytes:
    key = ver if ver in PYC_MAGIC else max(k for k in PYC_MAGIC if k <= ver)
    return struct.pack("<H", PYC_MAGIC[key]) + b"\r\n"


def pyc_header_len(ver) -> int:
    return 16 if ver >= (3, 7) else 12 if ver >= (3, 3) else 8


def make_header(magic: bytes, ver) -> bytes:
    return magic + b"\0" * (pyc_header_len(ver) - 4)


# ══════════════════════════════════════════════════════════════════════════════
#  Lecteur marshal maison — sûr (jamais d'exec), indépendant de la version courante
# ══════════════════════════════════════════════════════════════════════════════
class MarshalError(Exception):
    pass


class Pairs(list):
    """Représente un dict marshal (clés potentiellement non hashables)."""


@dataclass
class Code:
    name: str = ""
    qualname: str = ""
    filename: str = ""
    firstlineno: int = 0
    argcount: int = 0
    posonly: int = 0
    kwonly: int = 0
    flags: int = 0
    varnames: list = field(default_factory=list)
    names: list = field(default_factory=list)
    consts: list = field(default_factory=list)

    def children(self):
        return [c for c in flat(self.consts) if isinstance(c, Code)]

    def walk(self):
        yield self
        for c in self.children():
            yield from c.walk()


def flat(x):
    if isinstance(x, (list, tuple)):
        for y in x:
            yield from flat(y)
    else:
        yield x


class MarshalReader:
    def __init__(self, data: bytes, ver):
        self.d, self.i, self.ver = bytes(data), 0, ver
        self.refs: list = []
        self.interned: list = []
        self.py2 = ver[0] == 2

    # --- primitives
    def _b(self, n):
        if n < 0 or self.i + n > len(self.d):
            raise MarshalError("fin de données")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def i32(self):
        return struct.unpack("<i", self._b(4))[0]

    def _count(self):
        n = self.i32()
        if n < 0 or n > len(self.d) - self.i:
            raise MarshalError("taille incohérente")
        return n

    def _text(self, b, enc="utf-8"):
        return b.decode(enc, "replace")

    # --- objets
    def load_all(self):
        try:
            return self.load()
        except (struct.error, IndexError, RecursionError, UnicodeError, ValueError) as e:
            raise MarshalError(str(e))

    def load(self, depth=0):
        if depth > 250:
            raise MarshalError("imbrication excessive")
        code = self._b(1)[0]
        t, flag = chr(code & 0x7F), code & 0x80
        slot = None
        if flag and t not in "r0NFT.S":
            slot = len(self.refs)
            self.refs.append(None)
        obj = self._obj(t, depth)
        if slot is not None:
            self.refs[slot] = obj
        return obj

    def _obj(self, t, depth):
        if t == "0" or t == "N":
            return None
        if t == "F":
            return False
        if t == "T":
            return True
        if t == "S":
            return StopIteration
        if t == ".":
            return Ellipsis
        if t == "i":
            return self.i32()
        if t == "I":
            return struct.unpack("<q", self._b(8))[0]
        if t == "l":
            n = self.i32()
            cnt = abs(n)
            if cnt > 200000:
                raise MarshalError("entier géant")
            v = 0
            for k in range(cnt):
                v |= struct.unpack("<H", self._b(2))[0] << (15 * k)
            return -v if n < 0 else v
        if t == "g":
            return struct.unpack("<d", self._b(8))[0]
        if t == "y":
            return complex(*struct.unpack("<dd", self._b(16)))
        if t in "fx":
            def sf():
                return float(self._b(self._b(1)[0]).decode("ascii", "replace") or 0)
            return sf() if t == "f" else complex(sf(), sf())
        if t == "s":
            b = self._b(self._count())
            return self._text(b, "latin-1") if self.py2 else b
        if t in "tuaA":
            b = self._b(self._count())
            s = self._text(b, "latin-1" if (self.py2 and t == "t") else "utf-8")
            if t == "t" and self.py2:
                self.interned.append(s)
            return s
        if t in "zZ":
            return self._text(self._b(self._b(1)[0]), "ascii")
        if t == "R":
            idx = self.i32()
            return self.interned[idx] if 0 <= idx < len(self.interned) else ""
        if t == "r":
            idx = self.i32()
            return self.refs[idx] if 0 <= idx < len(self.refs) else None
        if t in "(":
            return tuple(self.load(depth + 1) for _ in range(self._count()))
        if t == ")":
            return tuple(self.load(depth + 1) for _ in range(self._b(1)[0]))
        if t in "[<>":
            return [self.load(depth + 1) for _ in range(self._count())]
        if t == "{":
            pairs = Pairs()
            while True:
                if self.d[self.i] == 0x30:
                    self.i += 1
                    break
                k = self.load(depth + 1)
                pairs.append((k, self.load(depth + 1)))
            return pairs
        if t == "c":
            return self._code(depth)
        raise MarshalError(f"type marshal inconnu {t!r} @ {self.i}")

    def _code(self, depth):
        v, L = self.ver, (lambda: self.load(depth + 1))
        argc = self.i32()
        posonly = self.i32() if v >= (3, 8) else 0
        kwonly = self.i32() if v >= (3, 0) else 0
        if v < (3, 11):
            self.i32()  # nlocals
        self.i32()  # stacksize
        flags = self.i32()
        L()  # co_code
        consts, names = L(), L()
        varnames = []
        if v < (3, 11):
            varnames = L()
            L(), L()  # freevars, cellvars
        else:
            lpn, kinds = L(), L()
            if isinstance(lpn, tuple) and isinstance(kinds, (bytes, bytearray)):
                varnames = [n for n, k in zip(lpn, kinds) if k & 0x20]
        filename, name = L(), L()
        qual = L() if v >= (3, 11) else name
        first = self.i32()
        L()  # lnotab / linetable
        if v >= (3, 11):
            L()  # exceptiontable
        return Code(name=str(name), qualname=str(qual), filename=str(filename), firstlineno=first,
                    argcount=argc, posonly=posonly, kwonly=kwonly, flags=flags,
                    varnames=[str(x) for x in (varnames or ())],
                    names=[str(x) for x in (names or ())],
                    consts=list(consts or ()))


def load_pyc(path: Path):
    raw = path.read_bytes()
    ver = magic_to_version(raw[:2])
    if ver is None:
        raise MarshalError(f"magic inconnu {raw[:4].hex()}")
    co = MarshalReader(raw[pyc_header_len(ver):], ver).load_all()
    if not isinstance(co, Code):
        raise MarshalError("ce n'est pas un code object")
    return ver, co


# ── squelette .py (repli quand aucun décompilateur ne sait traiter la version) ─
def signature(co: Code) -> str:
    names, parts = list(co.varnames), []
    pos, kw = co.argcount, co.kwonly
    for k, a in enumerate(names[:pos]):
        parts.append(a)
        if co.posonly and k == co.posonly - 1:
            parts.append("/")
    idx = pos + kw
    if co.flags & 0x04 and idx < len(names):
        parts.append("*" + names[idx])
        idx += 1
    elif kw:
        parts.append("*")
    parts += names[pos:pos + kw]
    if co.flags & 0x08 and idx < len(names):
        parts.append("**" + names[idx])
    return ", ".join(parts)


def _fmt(x):
    s = repr(x)
    return s if len(s) <= 90 else s[:87] + "..."


def skeleton_text(co: Code, ver, title: str) -> str:
    L = [f"# Squelette reconstruit par PYEXHUME depuis du bytecode Python {ver[0]}.{ver[1]} — {title}",
         "# Signatures, noms utilisés et constantes : ce n'est PAS le code source complet.", ""]

    def meta(c: Code, pad: str):
        used = [n for n in c.names if n and not n.startswith("__")][:30]
        consts = [k for k in flat(c.consts) if isinstance(k, (str, bytes, int, float)) and not isinstance(k, bool)]
        if used:
            L.append(f"{pad}# noms utilisés : {', '.join(used)}")
        for k in consts[:25]:
            L.append(f"{pad}# const {_fmt(k)}")

    def rec(c: Code, ind: int):
        pad = "    " * ind
        for ch in c.children():
            if ch.name.startswith("<"):
                continue
            if ch.flags & 0x1:  # CO_OPTIMIZED => fonction
                a = "async " if ch.flags & 0x80 else ""
                L.append(f"{pad}{a}def {ch.name}({signature(ch)}):  # ligne {ch.firstlineno}")
                meta(ch, pad + "    ")
                rec(ch, ind + 1)
                L.append(f"{pad}    ...")
            else:
                L.append(f"{pad}class {ch.name}:  # ligne {ch.firstlineno}")
                meta(ch, pad + "    ")
                rec(ch, ind + 1)
                L.append(f"{pad}    pass")
            L.append("")

    meta(co, "")
    L.append("")
    rec(co, 0)
    return "\n".join(L) + "\n"


# ══════════════════════════════════════════════════════════════════════════════
#  PyInstaller : CArchive + PYZ
# ══════════════════════════════════════════════════════════════════════════════
PYI_MAGIC = b"MEI\014\013\012\013\016"


@dataclass
class TocEntry:
    name: str
    pos: int
    csize: int
    usize: int
    compressed: bool
    typ: str


class PyInstArchive:
    def __init__(self, data):
        self.data = data
        self.toc: list[TocEntry] = []
        self.pyver = None
        self.pylib = ""
        self.cookie = ""
        self.overlay = 0

    def parse(self) -> bool:
        d = self.data
        pos = d.rfind(PYI_MAGIC)
        if pos < 0:
            return False
        size = len(d)
        probe = bytes(d[pos + 24:pos + 88]).lower()
        try:
            if b"python" in probe:
                _, plen, toc, toclen, pyver, lib = struct.unpack_from("!8sIIii64s", d, pos)
                csize, self.cookie = 88, "2.1+"
                self.pylib = lib.split(b"\0")[0].decode("latin-1")
            else:
                _, plen, toc, toclen, pyver = struct.unpack_from("!8sIIii", d, pos)
                csize, self.cookie = 24, "2.0"
        except struct.error:
            return False
        self.overlay = size - (plen + (size - pos - csize))
        if self.overlay < 0 or toclen <= 0 or toclen > size or toc > size:
            return False
        self.pyver = (pyver // 100, pyver % 100) if pyver >= 100 else (pyver // 10, pyver % 10)
        self._parse_toc(self.overlay + toc, toclen)
        return bool(self.toc)

    def _parse_toc(self, pos, length):
        d, end = self.data, pos + length
        while pos < end:
            (esize,) = struct.unpack_from("!i", d, pos)
            if esize < 19 or esize > 4096 or pos + esize > len(d):
                break
            epos, cs, us, flag, typ, name = struct.unpack_from(f"!IIIBc{esize - 18}s", d, pos + 4)
            name = name.rstrip(b"\0").decode("utf-8", "replace") or f"unnamed_{len(self.toc)}"
            self.toc.append(TocEntry(name, epos, cs, us, bool(flag), typ.decode("latin-1")))
            pos += esize

    def read(self, e: TocEntry) -> bytes:
        a = self.overlay + e.pos
        raw = bytes(self.data[a:a + e.csize])
        if e.compressed:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return raw
        return raw


def parse_pyz(blob: bytes, hint_ver):
    """Retourne (magic, ver, [(name, typecode, data_décompressée)], nb_chiffrés)."""
    if blob[:4] != b"PYZ\0":
        raise ValueError("signature PYZ absente")
    magic = blob[4:8]
    ver = magic_to_version(magic) or hint_ver
    (tocpos,) = struct.unpack("!i", blob[8:12])
    toc = MarshalReader(blob[tocpos:], ver).load_all()
    out, enc = [], 0
    for name, meta in toc:
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        typ, pos, length = meta[0], meta[1], meta[2]
        try:
            out.append((str(name), int(typ), zlib.decompress(blob[pos:pos + length])))
        except zlib.error:
            enc += 1  # PyInstaller < 6 avec --key (AES) : non géré
    return magic, ver, out, enc


# ══════════════════════════════════════════════════════════════════════════════
#  Classification des modules
# ══════════════════════════════════════════════════════════════════════════════
_FALLBACK_STD = ("abc argparse ast asyncio base64 bisect builtins bz2 calendar cmd codecs collections colorsys "
                 "concurrent configparser contextlib copy csv ctypes datetime decimal difflib dis email encodings "
                 "enum errno fnmatch fractions ftplib functools getpass gettext glob gzip hashlib heapq hmac html "
                 "http importlib inspect io ipaddress itertools json keyword linecache locale logging lzma marshal "
                 "math mimetypes multiprocessing netrc numbers operator os pathlib pickle pkgutil platform "
                 "plistlib posixpath pprint queue random re runpy sched secrets select selectors shlex shutil "
                 "signal site smtplib socket sqlite3 ssl stat statistics string struct subprocess sys sysconfig "
                 "tarfile tempfile textwrap threading time timeit tkinter token tokenize traceback types typing "
                 "unicodedata unittest urllib uuid warnings weakref webbrowser winreg xml zipfile zipimport zlib "
                 "_thread __future__ nt posix").split()
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | set(sys.builtin_module_names) | set(_FALLBACK_STD)
KNOWN_LIBS = set(("requests urllib3 certifi idna charset_normalizer chardet six setuptools pkg_resources "
                  "_distutils_hack pip wheel numpy pandas scipy matplotlib PIL cv2 cryptography cffi pycparser "
                  "psutil colorama yaml pytz dateutil win32 win32com win32api win32con win32gui win32file "
                  "win32process win32crypt pythoncom pywintypes Crypto Cryptodome nacl attr attrs "
                  "typing_extensions packaging pyparsing jaraco more_itertools zipp importlib_metadata "
                  "importlib_resources platformdirs tomli markupsafe jinja2 click tqdm rich pygments pynput "
                  "websocket websockets aiohttp multidict yarl frozenlist async_timeout aiosignal discord "
                  "customtkinter PyQt5 PyQt6 PySide2 PySide6 sip pygame sqlalchemy lxml bs4 soupsieve "
                  "pyautogui pyperclip keyboard mouse mss telebot telegram").split())
BOOT_PREFIX = ("pyimod", "pyiboot", "pyi_rth", "PyInstaller", "_pyi")


def classify(name: str, thirdparty: set, is_script=False) -> str:
    top = name.split(".")[0]
    if top.startswith(BOOT_PREFIX):
        return "boot"
    if is_script:
        return "entry"
    if top in STDLIB:
        return "stdlib"
    if top.lower().replace("-", "_") in thirdparty or top in KNOWN_LIBS:
        return "lib"
    return "local"


@dataclass
class Item:
    name: str
    role: str
    pyc: Path
    ver: tuple
    code: Code | None = None
    status: str = "-"
    tool: str = ""
    src: str = ""
    skeleton: str = ""
    dis: str = ""
    error: str = ""


# ══════════════════════════════════════════════════════════════════════════════
#  Extraction
# ══════════════════════════════════════════════════════════════════════════════
def extract_pyinstaller(arch: PyInstArchive, out: Path, args) -> tuple[list[Item], dict]:
    thirdparty = set()
    for e in arch.toc:
        m = re.match(r"^([^/\\]+?)-\d[^/\\]*\.(?:dist|egg)-info[/\\]", e.name)
        if m:
            thirdparty.add(m.group(1).lower().replace("-", "_"))
    pyc_dir, raw_dir = out / "pyc", out / "extracted"
    items: list[Item] = []
    stats = {"fichiers": 0, "chiffres": 0, "options": []}

    # magic fiable : celui du PYZ s'il existe, sinon table par version
    magic = magic_bytes(arch.pyver)
    for e in arch.toc:
        if e.typ in "zZ":
            blob = arch.read(e)
            if blob[:4] == b"PYZ\0":
                magic = blob[4:8]
                break
    ver = magic_to_version(magic) or arch.pyver

    for e in arch.toc:
        data = arch.read(e)
        try:
            if e.typ in "do":
                if e.typ == "o":
                    stats["options"].append(e.name)
            elif e.typ == "s":
                dest = safe_join(pyc_dir, e.name + ".pyc")
                write(dest, make_header(magic, ver) + data)
                items.append(Item(e.name, classify(e.name, thirdparty, True), dest, ver))
            elif e.typ in "mM":
                dest = safe_join(pyc_dir, e.name.replace(".", "/") + ".pyc")
                write(dest, data if data[2:4] == b"\r\n" else make_header(magic, ver) + data)
                items.append(Item(e.name, classify(e.name, thirdparty), dest, ver))
            elif e.typ in "zZ":
                _, pver, mods, enc = parse_pyz(data, ver)
                stats["chiffres"] += enc
                for name, typ, blob in mods:
                    if typ == 3:  # namespace package
                        continue
                    rel = name.replace(".", "/") + ("/__init__" if typ == 1 else "")
                    if typ == 2:
                        write(safe_join(pyc_dir / (e.name + "_data"), rel), blob)
                        continue
                    dest = safe_join(pyc_dir / (e.name + "_extracted"), rel + ".pyc")
                    write(dest, make_header(magic, pver) + blob)
                    items.append(Item(name, classify(name, thirdparty), dest, pver))
            else:
                write(safe_join(raw_dir, e.name), data)
                stats["fichiers"] += 1
        except (ValueError, OSError, MarshalError, struct.error) as ex:
            warn(f"entrée {e.name!r} ({e.typ}) ignorée : {ex}")
    stats["thirdparty"] = sorted(thirdparty)
    return items, stats


def extract_zip(path: Path, out: Path, offset_ok=True) -> tuple[list[Item], dict]:
    items, stats = [], {"fichiers": 0}
    with zipfile.ZipFile(path) as z:
        for zi in z.infolist():
            if zi.is_dir() or zi.file_size > 300 * 1024 * 1024:
                continue
            data = z.read(zi)
            if zi.filename.endswith(".pyc") and magic_to_version(data[:2]):
                ver = magic_to_version(data[:2])
                name = zi.filename[:-4].replace("/", ".").replace("\\", ".")
                name = name[:-9] if name.endswith(".__init__") else name
                dest = safe_join(out / "pyc", zi.filename)
                write(dest, data)
                items.append(Item(name, classify(name, set()), dest, ver))
            else:
                write(safe_join(out / "extracted", zi.filename), data)
                stats["fichiers"] += 1
    return items, stats


# ══════════════════════════════════════════════════════════════════════════════
#  Décompilation
# ══════════════════════════════════════════════════════════════════════════════
def find_exe(name: str):
    p = shutil.which(name)
    if p:
        return p
    base = Path(sys.executable).parent
    for cand in (base / name, base / (name + ".exe"), base / "Scripts" / (name + ".exe"),
                 Path.home() / ".pyexhume" / "bin" / name, Path.home() / ".pyexhume" / "bin" / (name + ".exe")):
        if cand.exists():
            return str(cand)
    return None


def run(cmd, timeout=90):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -9, "", "timeout"
    except OSError as e:
        return -1, "", str(e)


def tool_order(ver):
    if ver >= (3, 9):
        return ["pycdc"]
    if ver >= (3, 7):
        return ["decompyle3", "uncompyle6", "pycdc"]
    return ["uncompyle6", "decompyle3", "pycdc"]


BAD_MARKERS = re.compile(r"Unsupported|Parse error|Decompilation failed|Can't decompile|Warning:|# Unsupported|"
                         r"Stack history is not empty|block stack is not empty|Traceback", re.I)


def process_item(it: Item, out_src: Path, args, tools_avail):
    """Squelette (toujours) + décompilation (si outil) + désassemblage de repli."""
    try:
        if it.code is None:
            it.ver, it.code = load_pyc(it.pyc)
    except MarshalError as e:
        it.error = str(e)
        it.status = "illisible"
        return it
    rel = it.name.replace(".", "/")
    skel = out_src / (rel + ".skeleton.py")
    write(skel, skeleton_text(it.code, it.ver, it.name))
    it.skeleton = str(skel.relative_to(out_src.parent))
    if args.no_decompile:
        it.status = "squelette"
        return it

    best, best_tool, best_text = "fail", "", ""
    for tname in tool_order(it.ver):
        exe = tools_avail.get(tname)
        if not exe:
            continue
        rc, so, se = run([exe, str(it.pyc)])
        text = so.strip()
        if rc != 0 or not text:
            continue
        status = "partiel" if BAD_MARKERS.search(text) else "ok"
        if status == "ok" or best == "fail":
            best, best_tool, best_text = status, tname, text
        if status == "ok":
            break
    if best_text:
        dest = out_src / (rel + ".py")
        hdr = f"# Décompilé par PYEXHUME avec {best_tool} (Python {it.ver[0]}.{it.ver[1]}) — statut: {best}\n"
        write(dest, hdr + best_text + "\n")
        it.src = str(dest.relative_to(out_src.parent))
        it.status, it.tool = best, best_tool
    else:
        it.status = "fail" if any(tools_avail.get(t) for t in tool_order(it.ver)) else "sans-outil"
        pd = tools_avail.get("pydisasm")
        if pd:
            rc, so, _ = run([pd, str(it.pyc)])
            if so.strip():
                d = out_src / (rel + ".dis.txt")
                write(d, so)
                it.dis = str(d.relative_to(out_src.parent))
    return it


def setup_decompilers():
    info("Installation de xdis, uncompyle6, decompyle3 (pip)…")
    subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", "xdis", "uncompyle6", "decompyle3"])
    if find_exe("pycdc"):
        good("pycdc déjà présent")
        return
    need = [t for t in ("git", "cmake", "make") if not shutil.which(t)]
    if need or not (shutil.which("g++") or shutil.which("c++")):
        warn("pycdc (nécessaire pour Python ≥ 3.9) : il manque " + ", ".join(need or ["g++"]) +
             ". Compile-le à la main : https://github.com/zrax/pycdc")
        return
    root = Path.home() / ".pyexhume"
    src, binp = root / "pycdc", root / "bin"
    binp.mkdir(parents=True, exist_ok=True)
    if not src.exists():
        subprocess.run(["git", "clone", "--depth", "1", "https://github.com/zrax/pycdc", str(src)], check=False)
    subprocess.run(["cmake", "."], cwd=src, check=False)
    subprocess.run(["make", f"-j{os.cpu_count() or 2}"], cwd=src, check=False)
    for n in ("pycdc", "pycdas"):
        if (src / n).exists():
            shutil.copy2(src / n, binp / n)
    good("pycdc installé dans ~/.pyexhume/bin" if (binp / "pycdc").exists() else "échec de compilation de pycdc")


# ══════════════════════════════════════════════════════════════════════════════
#  Pelage statique des couches d'obfuscation (aucun exec/eval/marshal.loads natif)
# ══════════════════════════════════════════════════════════════════════════════
def _b64(s: bytes):
    s = re.sub(rb"\s+", b"", s)
    if len(s) < 16 or not re.fullmatch(rb"[A-Za-z0-9+/=_\-]+", s):
        return None
    s += b"=" * (-len(s) % 4)
    try:
        d = base64.urlsafe_b64decode(s) if re.search(rb"[-_]", s) else base64.b64decode(s)
    except (binascii.Error, ValueError):
        return None
    return d if len(d) >= 8 else None


def decode_layer(b: bytes):
    if b[:2] in (b"x\x9c", b"x\xda", b"x\x01", b"x^"):
        try:
            return "zlib", zlib.decompress(b)
        except zlib.error:
            pass
    if b[:2] == b"\x1f\x8b":
        try:
            return "gzip", gzip.decompress(b)
        except (OSError, EOFError, zlib.error):
            pass
    if b[:3] == b"BZh":
        try:
            return "bz2", bz2.decompress(b)
        except (OSError, ValueError):
            pass
    if b[:6] == b"\xfd7zXZ\x00":
        try:
            return "lzma", lzma.decompress(b)
        except lzma.LZMAError:
            pass
    s = b.strip()
    if len(s) >= 16 and re.fullmatch(rb"(?:[0-9a-fA-F]{2})+", s):
        try:
            return "hex", binascii.unhexlify(s)
        except binascii.Error:
            pass
    d = _b64(s)
    if d:
        return "base64", d
    return None


def kind_of(b: bytes) -> str:
    if b[:1] == b"\xe3" and len(b) > 20:
        return "marshal"
    if b[:2] == b"MZ":
        return "pe"
    if b[:4] == b"\x7fELF":
        return "elf"
    if b[:2] == b"PK":
        return "zip"
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return "binary"
    if re.search(r"^\s*(import |from \w+ import |def |class )", t, re.M):
        return "python"
    return "text" if sum(ch.isprintable() or ch in "\r\n\t" for ch in t) / max(len(t), 1) > 0.95 else "binary"


def peel(blob: bytes):
    chain, cur = [], blob
    for _ in range(12):
        if kind_of(cur) in ("marshal", "pe", "elf", "zip", "python"):
            break
        r = decode_layer(cur)
        if not r:
            break
        chain.append(r[0])
        cur = r[1]
    return chain, cur, kind_of(cur)


def run_peel(items: list[Item], out: Path, ver_hint, pool: list[str]) -> tuple[list[dict], list[Item]]:
    """Cherche dans les constantes des couches encodées ; retourne (rapport, nouveaux Items marshal)."""
    results, new_items, seen = [], [], set()
    cands = []
    for it in items:
        if not it.code:
            continue
        for c in it.code.walk():
            for k in flat(c.consts):
                if isinstance(k, str) and len(k) >= 60:
                    cands.append((it.name, k.encode("utf-8", "ignore")))
                elif isinstance(k, (bytes, bytearray)) and len(k) >= 32:
                    cands.append((it.name, bytes(k)))
    n = 0
    for origin, blob in cands:
        h = hashlib.sha1(blob).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        chain, final, kind = peel(blob)
        if kind in ("binary", "text") and not chain:
            continue
        if kind in ("binary", "text") and chain and not re.search(rb"https?://|import |powershell", final, re.I):
            continue
        n += 1
        ext = {"marshal": "marshal", "pe": "exe", "elf": "elf", "zip": "zip", "python": "py"}.get(kind, "txt")
        dest = out / "peeled" / f"{n:03d}_{origin.replace('.', '_')}_{'-'.join(chain) or 'direct'}.{ext}"
        write(dest, final)
        entry = {"origine": origin, "couches": chain or ["(direct)"], "type_final": kind,
                 "taille": len(final), "sha256": hashlib.sha256(final).hexdigest(),
                 "fichier": str(dest.relative_to(out))}
        if kind == "python":
            pool.append(final.decode("utf-8", "replace"))
        elif kind == "text":
            pool.append(final.decode("utf-8", "replace"))
        elif kind == "marshal":
            for v in ([ver_hint] if ver_hint else []) + sorted(PYC_MAGIC, reverse=True):
                try:
                    co = MarshalReader(final, v).load_all()
                except MarshalError:
                    continue
                if isinstance(co, Code):
                    pyc = dest.with_suffix(".pyc")
                    write(pyc, make_header(magic_bytes(v), v) + final)
                    it2 = Item(f"peeled_{n:03d}", "peeled", pyc, v, code=co)
                    new_items.append(it2)
                    entry["python"] = f"{v[0]}.{v[1]}"
                    break
        results.append(entry)
    return results, new_items


# ══════════════════════════════════════════════════════════════════════════════
#  IOC + comportements
# ══════════════════════════════════════════════════════════════════════════════
IOC_RX = {
    "url": re.compile(r"https?://[^\s'\"<>\\]{4,200}"),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "email": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{2,24}){1,3}\b"),
    "webhook_discord": re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+"),
    "token_telegram": re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b"),
    "registre": re.compile(r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s'\"]{3,150}"),
    "onion": re.compile(r"\b[a-z2-7]{16,56}\.onion\b"),
    "chemin_windows": re.compile(r"\b[A-Za-z]:\\[^\s'\"<>|*?]{3,150}"),
    "powershell": re.compile(r"(?i)powershell[^\n]{0,160}"),
}
URL_NOISE = re.compile(r"w3\.org|python\.org|schemas\.|apache\.org|json-schema|mozilla\.org|example\.(com|org)|localhost")

RULES = [
    ("Exécution dynamique de code", 2, r"\b(exec|eval)\b"),
    ("Décodage / désérialisation (obfuscation)", 2, r"\b(marshal|b64decode|a85decode|decompress|rot_13)\b"),
    ("Réseau", 1, r"\b(socket|urllib\w*|requests|http\.client|httpx|aiohttp|websockets?|ftplib|smtplib|paramiko)\b"),
    ("Exfiltration (webhook / bot / mail)", 4,
     r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org|\bsendMessage\b|\bwebhook\b|pastebin|transfer\.sh|anonfiles|gofile"),
    ("Exécution de commandes système", 2, r"\b(subprocess|Popen|os\.system|check_output|ShellExecute\w*|cmd\.exe|powershell)\b"),
    ("Persistance", 4, r"CurrentVersion\\Run|\bschtasks\b|\bwinreg\b|Startup|\bRunOnce\b|\bHKCU\b|\bHKLM\b"),
    ("Capture clavier / écran / webcam / presse-papiers", 4,
     r"\bpynput\b|\bkeyboard\b|GetAsyncKeyState|SetWindowsHookEx|ImageGrab|\bpyautogui\b|VideoCapture|\bmss\b|pyaudio|sounddevice|pyperclip"),
    ("Accès aux données de navigateurs / identifiants", 5,
     r"Login Data|Local State|CryptUnprotectData|win32crypt|encrypted_key|Web Data|User Data|wallet\.dat|leveldb"),
    ("API Windows bas niveau / injection", 4,
     r"\bwindll\b|VirtualAlloc|CreateRemoteThread|WriteProcessMemory|NtUnmapViewOfSection|VirtualProtect|kernel32|ntdll|RtlMoveMemory"),
    ("Chiffrement de fichiers", 2, r"\bFernet\b|\bAES\b|ChaCha20|PKCS1_OAEP|\bRSA\b"),
    ("Indices de rançongiciel", 5, r"ransom|files (?:have been|are) encrypted|bitcoin|\.onion|decrypt(?:ion)? (?:key|your files)"),
    ("Anti-analyse / détection de sandbox", 3,
     r"IsDebuggerPresent|\bVBOX\w*|VMware|vmtoolsd|SbieDll|wireshark|procmon|x64dbg|ollydbg|sys\.gettrace"),
    ("Neutralisation de défenses système", 5,
     r"Set-MpPreference|DisableRealtimeMonitoring|advfirewall|vssadmin|bcdedit|wevtutil|DisableAntiSpyware"),
    ("Reconnaissance système", 1, r"getpass|platform\.(?:node|uname)|getnode|\bwmic\b|systeminfo|ipconfig|whoami"),
]
RULES = [(t, w, re.compile(rx, re.I)) for t, w, rx in RULES]


def gather(co: Code):
    strs, names = set(), set()
    for c in co.walk():
        names.update(n for n in c.names if n)
        names.add(c.name)
        for k in flat(c.consts):
            if isinstance(k, str) and len(k) >= 4:
                strs.add(k)
            elif isinstance(k, (bytes, bytearray)) and len(k) >= 6:
                t = bytes(k).decode("latin-1")
                if sum(32 <= ord(ch) < 127 for ch in t) / len(t) > 0.9:
                    strs.add(t)
    return strs, names


def extract_iocs(texts) -> dict:
    found = {k: set() for k in IOC_RX}
    for t in texts:
        if len(t) > 400_000:
            t = t[:400_000]
        for kind, rx in IOC_RX.items():
            for m in rx.finditer(t):
                v = m.group(0).rstrip(".,;)")
                if kind == "url" and URL_NOISE.search(v):
                    continue
                if kind == "ipv4":
                    o = v.split(".")
                    if o[0] == "0" or v == "255.255.255.255" or any(len(x) > 1 and x[0] == "0" for x in o):
                        continue
                found[kind].add(v)
    return {k: sorted(v)[:200] for k, v in found.items() if v}


def score_behaviors(blob: str):
    hits, total = [], 0
    for tag, w, rx in RULES:
        m = {x.group(0) for x in rx.finditer(blob)}
        if m:
            hits.append({"tag": tag, "poids": w, "indices": sorted(m, key=str.lower)[:8]})
            total += w
    verdict = "faible" if total <= 4 else "à surveiller" if total <= 12 else "très suspect"
    return hits, total, verdict


def ascii_strings(data, limit=64 * 1024 * 1024, cap=150_000):
    chunk = bytes(data[:limit])
    return [m.group(0).decode("ascii") for m, _ in zip(re.finditer(rb"[\x20-\x7e]{6,}", chunk), range(cap))]


PACKERS = {
    "PyInstaller": [PYI_MAGIC, b"pyi-runtime-tmpdir", b"PyInstaller:"],
    "Nuitka (compilé en C — non décompilable en Python)": [b"Nuitka", b"__nuitka"],
    "PyArmor (bytecode chiffré)": [b"pyarmor", b"pytransform", b"__pyarmor__"],
    "cx_Freeze": [b"cx_Freeze", b"cx_freeze"],
    "py2exe": [b"PYTHONSCRIPT", b"py2exe"],
    "PyOxidizer": [b"PyOxidizer", b"pyoxidizer"],
}


# ══════════════════════════════════════════════════════════════════════════════
#  Rapport HTML
# ══════════════════════════════════════════════════════════════════════════════
def render_html(R: dict) -> str:
    e = html.escape

    def table(head, rows):
        th = "".join(f"<th>{e(h)}</th>" for h in head)
        tr = "".join("<tr>" + "".join(f"<td>{c if isinstance(c, _Raw) else e(str(c))}</td>" for c in r) + "</tr>"
                     for r in rows)
        return f"<table><thead><tr>{th}</tr></thead><tbody>{tr}</tbody></table>"

    class _Raw(str):
        pass

    badge = {"ok": "ok", "partiel": "warn", "squelette": "info", "fail": "bad", "sans-outil": "info", "illisible": "bad"}
    sc = R["score"]
    col = "#3fb950" if sc <= 4 else "#d29922" if sc <= 12 else "#f85149"
    f = R["fichier"]
    mods = [[m["name"], m["role"], _Raw(f'<span class="b {badge.get(m["status"], "info")}">{e(m["status"])}</span>'),
             m["tool"], m["python"], m["fichier"]] for m in R["modules"] if m["role"] in ("entry", "local", "peeled")]
    iocs = "".join(f"<h3>{e(k)} <small>({len(v)})</small></h3><pre>{e(chr(10).join(v))}</pre>"
                   for k, v in R["iocs"].items()) or "<p>Aucun IOC relevé.</p>"
    beh = table(["Comportement", "Poids", "Indices"], [[b["tag"], b["poids"], ", ".join(b["indices"])]
                                                       for b in R["comportements"]]) if R["comportements"] else "<p>Rien de notable.</p>"
    peeled = table(["Origine", "Couches", "Type final", "Taille", "Fichier"],
                   [[p["origine"], " → ".join(p["couches"]), p["type_final"], p["taille"], p["fichier"]]
                    for p in R["peel"]]) if R["peel"] else "<p>Aucune couche encodée détectée.</p>"
    deps = ", ".join(R["dependances"]) or "—"
    notes = "".join(f"<li>{e(n)}</li>" for n in R["notes"])
    return f"""<!doctype html><html lang="fr"><meta charset="utf-8"><title>PYEXHUME — {e(f['nom'])}</title>
<style>
:root{{--bg:#0d1117;--fg:#c9d1d9;--mut:#8b949e;--card:#161b22;--bd:#30363d;--ac:#58a6ff}}
@media(prefers-color-scheme:light){{:root{{--bg:#fff;--fg:#1f2328;--mut:#59636e;--card:#f6f8fa;--bd:#d0d7de;--ac:#0969da}}}}
body{{background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;padding:2rem;max-width:1200px;margin:auto}}
h1{{margin:.2rem 0}}h2{{border-bottom:1px solid var(--bd);padding-bottom:.3rem;margin-top:2rem}}small{{color:var(--mut)}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}}
.card{{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:14px}}
.card b{{display:block;font-size:22px}}table{{width:100%;border-collapse:collapse;background:var(--card);border-radius:8px;overflow:hidden}}
th,td{{text-align:left;padding:6px 10px;border-bottom:1px solid var(--bd);vertical-align:top;word-break:break-word}}
th{{color:var(--mut);font-weight:600}}pre{{background:var(--card);border:1px solid var(--bd);padding:10px;border-radius:8px;overflow:auto;max-height:280px}}
.b{{padding:1px 8px;border-radius:10px;font-size:12px}}.ok{{background:#23863633;color:#3fb950}}.warn{{background:#9e6a0333;color:#d29922}}
.bad{{background:#da363333;color:#f85149}}.info{{background:#388bfd33;color:var(--ac)}}code{{color:var(--ac)}}
</style>
<h1>🔎 PYEXHUME <small>rapport d'analyse statique</small></h1>
<p><code>{e(f['nom'])}</code> — {e(f['taille_h'])} — entropie {f['entropie']:.2f}<br>
<small>MD5 {f['md5']}<br>SHA1 {f['sha1']}<br>SHA256 {f['sha256']}</small></p>
<div class="cards">
 <div class="card"><small>Packer</small><b>{e(', '.join(R['packers']) or 'inconnu')}</b></div>
 <div class="card"><small>Version de Python</small><b>{e(R['python'] or '?')}</b></div>
 <div class="card"><small>Score heuristique</small><b style="color:{col}">{sc} — {e(R['verdict'])}</b></div>
 <div class="card"><small>Modules (entry / local / lib / stdlib)</small><b>{R['compte']['entry']} / {R['compte']['local']} / {R['compte']['lib']} / {R['compte']['stdlib']}</b></div>
</div>
<p><small>Le score est un indicateur heuristique (mots-clés dans le code utilisateur), pas un verdict : un logiciel légitime peut en déclencher beaucoup.</small></p>
<h2>Notes</h2><ul>{notes}</ul>
<h2>Comportements</h2>{beh}
<h2>IOC</h2>{iocs}
<h2>Couches d'obfuscation pelées</h2>{peeled}
<h2>Modules analysés</h2>{table(['Module', 'Rôle', 'Statut', 'Outil', 'Python', 'Fichier .pyc'], mods)}
<h2>Dépendances tierces détectées</h2><p>{e(deps)}</p>
<small>Généré par PYEXHUME {VERSION} le {e(R['date'])}</small></html>"""


# ══════════════════════════════════════════════════════════════════════════════
#  Pipeline principal
# ══════════════════════════════════════════════════════════════════════════════
def analyze(target: Path, out: Path, args) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    notes: list[str] = []
    with open(target, "rb") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            raise SystemExit(red("fichier vide"))
        data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            return _analyze(target, out, args, data, notes)
        finally:
            data.close()


def _analyze(target: Path, out: Path, args, data, notes) -> dict:
    size = len(data)
    sample = bytes(data[:4 << 20]) + (bytes(data[-(4 << 20):]) if size > (8 << 20) else b"")
    hashes = file_hashes(data)
    fi = {"nom": target.name, "taille": size, "taille_h": human(size), "entropie": entropy(sample), **hashes}
    info(f"{bold(target.name)}  {human(size)}  sha256={hashes['sha256'][:16]}…  entropie={fi['entropie']:.2f}")

    packers = [name for name, marks in PACKERS.items() if any(data.find(m) != -1 for m in marks)]
    items: list[Item] = []
    stats: dict = {}
    pyver = None
    arch = None

    # ── 1. extraction selon le conteneur
    if target.suffix == ".pyc" or data[:2] != b"MZ" and magic_to_version(bytes(data[:2])) and data[2:4] == b"\r\n":
        ver = magic_to_version(bytes(data[:2]))
        dest = out / "pyc" / target.name
        write(dest, bytes(data))
        items = [Item(target.stem, "entry", dest, ver)]
        packers = packers or ["(fichier .pyc seul)"]
        pyver = ver
    else:
        arch = PyInstArchive(data)
        if arch.parse():
            pyver = arch.pyver
            good(f"PyInstaller (cookie {arch.cookie}) — Python {pyver[0]}.{pyver[1]} — {len(arch.toc)} entrées")
            if args.list:
                for en in arch.toc:
                    print(f"  {en.typ}  {en.usize:>10}  {en.name}")
                raise SystemExit(0)
            items, stats = extract_pyinstaller(arch, out, args)
            if stats.get("chiffres"):
                notes.append(f"{stats['chiffres']} module(s) du PYZ sont chiffrés (--key, PyInstaller < 6) : "
                             "récupère la clé dans pyimod00_crypto_key puis déchiffre en AES-CFB — non automatisé.")
        elif zipfile.is_zipfile(target) or _zip_overlay(target):
            good("conteneur ZIP (cx_Freeze / py2exe / library.zip)")
            items, stats = extract_zip(target, out)
            if items:
                pyver = items[0].ver
        else:
            warn("aucune archive Python extractible — repli sur l'analyse de chaînes du binaire")

    if args.list and not items:
        raise SystemExit(0)

    for p in packers:
        if p.startswith("Nuitka"):
            notes.append("Nuitka compile le Python en C : le bytecode d'origine n'existe pas. "
                         "L'outil se limite aux chaînes/IOC ; il faudra un désassembleur natif (Ghidra, IDA).")
        if p.startswith("PyArmor"):
            notes.append("PyArmor détecté : le bytecode est chiffré, la décompilation directe échouera en général.")

    # ── 2. chargement des .pyc (analyse = entry + local, ou tout avec --all)
    wanted = ("entry", "local") if not args.all else ("entry", "local", "lib", "peeled")
    todo = [it for it in items if it.role in wanted]
    info(f"{len(items)} modules Python récupérés — {len(todo)} à analyser")
    for it in todo:
        try:
            it.ver, it.code = load_pyc(it.pyc)
        except MarshalError as ex:
            it.status, it.error = "illisible", str(ex)

    # ── 3. pelage statique
    pool: list[str] = []
    peeled, new_items = [], []
    if not args.no_peel:
        peeled, new_items = run_peel([i for i in todo if i.code], out, pyver, pool)
        if peeled:
            warn(f"{len(peeled)} charge(s) cachée(s) pelée(s) dans {out / 'peeled'}")
        items += new_items
        todo += new_items

    # ── 4. décompilation (parallèle)
    tools = {n: find_exe(n) for n in ("pycdc", "decompyle3", "uncompyle6", "pydisasm")}
    have = [n for n, p in tools.items() if p and n != "pydisasm"]
    if not args.no_decompile:
        if have:
            info("décompilateurs : " + ", ".join(have))
        else:
            warn("aucun décompilateur trouvé (lance `python pyexhume.py --setup`) — squelettes uniquement")
    out_src = out / "src"
    with cf.ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 2)) as ex:
        list(ex.map(lambda it: process_item(it, out_src, args, tools), [i for i in todo if i.status != "illisible"]))
    for it in todo:
        if it.status in ("ok", "partiel"):
            good(f"{it.name:<32} {it.status:<8} ({it.tool})")
        elif it.status != "-":
            (warn if it.status in ("squelette", "sans-outil") else bad)(f"{it.name:<32} {it.status}")

    # ── 5. IOC + comportements
    texts, names_all = list(pool), set()
    for it in todo:
        if it.code:
            s, n = gather(it.code)
            texts += list(s)
            names_all |= n
    if not any(it.code for it in todo):  # Nuitka / inconnu : chaînes brutes du binaire
        texts += ascii_strings(data)
        notes.append("Analyse faite sur les chaînes ASCII brutes du binaire (pas de bytecode accessible).")
    deps = sorted({i.name.split(".")[0] for i in items if i.role == "lib"} | set(stats.get("thirdparty", [])))
    blob = "\n".join(texts) + "\n" + "\n".join(names_all) + "\n" + "\n".join(deps)
    iocs = extract_iocs(texts)
    behaviors, score, verdict = score_behaviors(blob)
    if any("pyarmor" in s.lower() for s in list(names_all)[:5000] + deps):
        notes.append("Références PyArmor/pytransform dans le code : probable obfuscation.")

    # ── 6. rapport
    count = collections.Counter(i.role for i in items)
    R = {
        "outil": f"pyexhume {VERSION}", "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "fichier": fi, "packers": packers, "python": f"{pyver[0]}.{pyver[1]}" if pyver else None,
        "compte": {k: count.get(k, 0) for k in ("entry", "local", "lib", "stdlib", "boot", "peeled")},
        "modules": [{"name": i.name, "role": i.role, "status": i.status, "tool": i.tool,
                     "python": f"{i.ver[0]}.{i.ver[1]}", "fichier": str(i.pyc.relative_to(out)),
                     "source": i.src, "squelette": i.skeleton, "desassemblage": i.dis, "erreur": i.error}
                    for i in items],
        "dependances": deps, "comportements": behaviors, "score": score, "verdict": verdict,
        "iocs": iocs, "peel": peeled, "notes": notes,
        "pyinstaller": ({"cookie": arch.cookie, "python": f"{arch.pyver[0]}.{arch.pyver[1]}",
                         "lib": arch.pylib, "entrees": len(arch.toc), "options": stats.get("options", [])}
                        if arch and arch.toc else None),
    }
    write(out / "report.json", json.dumps(R, indent=2, ensure_ascii=False, default=str))
    if not args.no_html:
        write(out / "report.html", render_html(R))
    return R


def _zip_overlay(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as z:
            return any(n.endswith(".pyc") for n in z.namelist())
    except (zipfile.BadZipFile, OSError):
        return False


def summary(R: dict, out: Path):
    log("")
    log(bold("═" * 64))
    log(f" Packer      : {', '.join(R['packers']) or 'inconnu'}")
    log(f" Python      : {R['python'] or '?'}")
    c = R["compte"]
    log(f" Modules     : {c['entry']} entry · {c['local']} local · {c['lib']} lib · {c['stdlib']} stdlib · {c['boot']} boot")
    colr = green if R["score"] <= 4 else yellow if R["score"] <= 12 else red
    log(f" Score       : {colr(str(R['score']) + ' — ' + R['verdict'])}  {dim('(heuristique, pas un verdict)')}")
    for b in R["comportements"]:
        log(f"   • {b['tag']} {dim('[' + ', '.join(b['indices'][:4]) + ']')}")
    for k, v in R["iocs"].items():
        log(f" IOC {k:<16}: {len(v)}  {dim(v[0][:70])}")
    for n in R["notes"]:
        warn(n)
    log(bold("═" * 64))
    log(f" Sortie → {out.resolve()}")
    log(f"   src/ (code décompilé + squelettes) · pyc/ · extracted/ · peeled/ · report.html · report.json")


def main():
    global QUIET
    ap = argparse.ArgumentParser(prog="pyexhume", description="Reverse d'exécutables Python (analyse statique).")
    ap.add_argument("target", nargs="?", help=".exe / ELF / .zip / .pyc à analyser")
    ap.add_argument("-o", "--output", help="dossier de sortie (défaut: <nom>_exhume)")
    ap.add_argument("--all", action="store_true", help="analyser/décompiler aussi les bibliothèques tierces")
    ap.add_argument("--list", action="store_true", help="lister le contenu de l'archive PyInstaller et quitter")
    ap.add_argument("--no-decompile", action="store_true", help="extraction + squelettes seulement")
    ap.add_argument("--no-peel", action="store_true", help="ne pas chercher de couches base64/zlib/marshal")
    ap.add_argument("--no-html", action="store_true")
    ap.add_argument("--setup", action="store_true", help="installer les décompilateurs (xdis, uncompyle6, decompyle3, pycdc)")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()
    QUIET = args.quiet
    log(cyan(BANNER))
    if args.setup:
        setup_decompilers()
        return 0
    if not args.target:
        ap.print_help()
        return 1
    target = Path(args.target)
    if not target.is_file():
        bad(f"fichier introuvable : {target}")
        return 2
    out = Path(args.output) if args.output else Path(f"{target.stem}_exhume")
    R = analyze(target, out, args)
    summary(R, out)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except BrokenPipeError:
        sys.exit(0)
