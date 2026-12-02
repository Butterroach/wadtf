# Copyright(c) Butterroach 2026
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for wadtf. Inherently can NOT test engine compatibility! Still need a real machine for that one."""

import unittest
from io import BytesIO
from pathlib import Path

import wadtf


class TestWadtf(unittest.TestCase):
    def test_empty(self) -> None:
        w = wadtf.WAD()
        self.assertEqual(len(w), 0)
        self.assertEqual(w.wad_type, wadtf.WADType.PWAD)
        self.assertEqual(w, wadtf.WAD())

    def test_deserialize(self) -> None:
        w = wadtf.WAD()
        w.append(wadtf.Lump(name=b"TEST", contents=b"hi\n"))
        w.append(wadtf.Lump(name=bytearray(b"HI"), contents=b"hi"))
        w2 = wadtf.WAD(
            BytesIO(
                b"PWAD\x02\x00\x00\x00\x11\x00\x00\x00hi\nhi\x0c\x00\x00\x00\x03\x00\x00\x00TEST\x00\x00\x00\x00\x0f\x00\x00\x00\x02\x00\x00\x00HI\x00\x00\
\x00\x00\x00\x00",
            ),
        )
        self.assertEqual(w2, w)
        self.assertEqual(w, w2)
        w.wad_type = wadtf.WADType.IWAD
        self.assertNotEqual(w, w2)
        self.assertNotEqual(w2, w)

        w3 = wadtf.WAD(
            BytesIO(
                b"IWAD\x00\x00\x00\x02\x00\x00\x00\x11hi\nhi\x00\x00\x00\x0c\x00\x00\x00\x03TEST\x00\x00\x00\x00\x00\x00\x00\x0f\x00\x00\x00\x02HI\x00\x00\
\x00\x00\x00\x00",
            ),
            big_endian=True,
        )
        self.assertEqual(w, w3)
        self.assertEqual(w3, w)

    def test_roundtrip(self) -> None:
        w = wadtf.WAD()
        w.wad_type = wadtf.WADType.IWAD
        for i in range(50):
            w.append(
                wadtf.Lump(
                    name=f"HI{i}".encode(), contents=b"hello " * (i - 1) + b"hello!"
                )
            )
        self.assertEqual(w, wadtf.WAD(BytesIO(w.serialize())))
        self.assertEqual(
            w,
            wadtf.WAD(
                BytesIO(w.serialize(big_endian=True, watermark=b"wadtf")),
                big_endian=True,
            ),
        )

    def test_serialization(self) -> None:
        w = wadtf.WAD()
        w.append(
            wadtf.Lump(
                name=b"hAh\x22awem", contents=b"lowkey\x00boring\x11like\x22come\x33on"
            )
        )
        self.assertEqual(
            w.serialize(),
            b'PWAD\x01\x00\x00\x00&\x00\x00\x00lowkey\x00boring\x11like"come3on\x0c\x00\x00\x00\x1a\x00\x00\x00hAh"awem',
        )
        self.assertEqual(
            w.serialize(big_endian=True),
            b'PWAD\x00\x00\x00\x01\x00\x00\x00&lowkey\x00boring\x11like"come3on\x00\x00\x00\x0c\x00\x00\x00\x1ahAh"awem',
        )
        self.assertEqual(
            w.serialize(magic=b"WDTF"),
            b'WDTF\x01\x00\x00\x00&\x00\x00\x00lowkey\x00boring\x11like"come3on\x0c\x00\x00\x00\x1a\x00\x00\x00hAh"awem',
        )
        self.assertEqual(
            w.serialize(watermark=b"e\x11e\x21e\x03eeee"),
            b'PWAD\x01\x00\x00\x000\x00\x00\x00e\x11e!e\x03eeeelowkey\x00boring\x11like"come3on\x16\x00\x00\x00\x1a\x00\x00\x00hAh"awem',
        )

    def test_errors(self) -> None:
        wadtf.WAD(
            BytesIO(
                b"PWAD\x01\x00\x00\x00\x1d\x00\x00\x00evil little thing\x0c\x00\x00\x00\x11\x00\x00\x00hi\x00\x00\x00\x00\x00\x00"
            )
        )
        with self.assertRaises(wadtf.InvalidHeaderError):
            wadtf.WAD(
                BytesIO(
                    b"PWAD\x02\x00\x00\x00\x1d\x00\x00\x00evil little thing\x0c\x00\x00\x00\x11\x00\x00\x00hi\x00\x00\x00\x00\x00\x00"
                )
            )
        with self.assertRaises(wadtf.InvalidEntryError):
            wadtf.WAD(
                BytesIO(
                    b"PWAD\x01\x00\x00\x00\x1d\x00\x00\x00evil little thing\x0a\x00\x00\x00\x11\x00\x00\x00hi\x00\x00\x00\x00\x00\x00"
                )
            )
        with self.assertRaises(wadtf.InvalidEntryError):
            wadtf.WAD(
                BytesIO(
                    b"PWAD\x01\x00\x00\x00\x1d\x00\x00\x00evil little thing\x0c\x00\x00\x00\x1f\x00\x00\x00hi\x00\x00\x00\x00\x00\x00"
                )
            )
        with self.assertRaises(wadtf.ClosedWAD):
            w = wadtf.WAD()
            w.close()
            w.append(wadtf.Lump(name=b"BYE", contents=b"i am EVIL"))
        with self.assertRaises(TypeError):
            w = wadtf.WAD()
            w.append(wadtf.Lump(name="STRING", contents=b"very sneaky string"))  # type: ignore
            w.serialize()
        with self.assertRaises(wadtf.InvalidLumpError):
            w = wadtf.WAD()
            w.append(wadtf.Lump(name=b"TOOLONGLUMPNAMEOHMYGOD", contents=b"long"))
            w.serialize()
        with self.assertRaises(wadtf.InvalidHeaderError):
            wadtf.WAD(BytesIO(b"NOT A WAD FILE!!!!!!!!"))
        with self.assertRaises(EOFError):
            wadtf.WAD(
                BytesIO(b"PWAD\x02\x00\x00\x00\x1d")
            )  # sudden infant death syndrome

    def test_the_ultimate(self) -> None:
        with wadtf.open_wad(Path(__file__).parent / "theultimatetest.wad") as w:
            self.assertEqual(len(w), 10)
            self.assertEqual(w[4].lump_type, wadtf.LumpType.SPRITE)
            self.assertEqual(w[6].lump_type, wadtf.LumpType.SPRITE)
            w2 = wadtf.WAD()
            for lump in (
                wadtf.Lump(name=b"", contents=b""),
                wadtf.Lump(name=b"", contents=b""),
                wadtf.Lump(name=b"", contents=b""),
                wadtf.Lump(name=b"S_START", contents=b""),
                wadtf.Lump(name=b"HELLO\x01", contents=b""),
                wadtf.Lump(name=b"MYNAME\x19", contents=b"butterroach\n\n\n\n\n\n\n"),
                wadtf.Lump(name=b"EWFWEF11", contents=b""),
                wadtf.Lump(name=b"S_END", contents=b""),
                wadtf.Lump(name=b"HI\x00\x0e", contents=b"\x0e"),
                wadtf.Lump(name=b"GI\x00\x00\x0e", contents=b""),
            ):
                w2.append(lump)
            self.assertEqual(w, w2)


if __name__ == "__main__":
    unittest.main()
