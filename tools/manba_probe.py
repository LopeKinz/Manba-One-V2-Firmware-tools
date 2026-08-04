"""
manba_probe.py — liest den Manba One v2 im DFU-Modus aus.

Eigenstaendige Reimplementierung des Protokolls aus PROTOKOLL.md.
Braucht KEINE Herstellersoftware, aber ADMINISTRATORRECHTE
(IOCTL_SCSI_PASS_THROUGH_DIRECT ist privilegiert).

NUR LESEND. Es wird ausschliesslich F1 (Info) und F2 (Status) gesendet.
Der Schreibbefehl F0 ist bewusst nicht implementiert.

Aufruf:
    python manba_probe.py           alle Wechseldatentraeger absuchen
    python manba_probe.py E         nur Laufwerk E:
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import string

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

GENERIC_READ, GENERIC_WRITE = 0x80000000, 0x40000000
FILE_SHARE_READ, FILE_SHARE_WRITE = 1, 2
OPEN_EXISTING = 3
INVALID_HANDLE = wt.HANDLE(-1).value

IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014
SCSI_IOCTL_DATA_OUT, SCSI_IOCTL_DATA_IN = 0, 1

CDB_WRITE = bytes([0xF0] + [0] * 9)   # dokumentiert, hier nicht benutzt
CDB_INFO = bytes([0xF1] + [0] * 9)
CDB_STATUS = bytes([0xF2] + [0] * 9)


class SPTD(ctypes.Structure):
    _fields_ = [
        ("Length", ctypes.c_ushort),
        ("ScsiStatus", ctypes.c_ubyte),
        ("PathId", ctypes.c_ubyte),
        ("TargetId", ctypes.c_ubyte),
        ("Lun", ctypes.c_ubyte),
        ("CdbLength", ctypes.c_ubyte),
        ("SenseInfoLength", ctypes.c_ubyte),
        ("DataIn", ctypes.c_ubyte),
        ("DataTransferLength", ctypes.c_ulong),
        ("TimeOutValue", ctypes.c_ulong),
        ("DataBuffer", ctypes.c_void_p),
        ("SenseInfoOffset", ctypes.c_ulong),
        ("Cdb", ctypes.c_ubyte * 16),
    ]


class SPTDWB(ctypes.Structure):
    _fields_ = [
        ("sptd", SPTD),
        ("_pad", ctypes.c_ulong),
        ("sense", ctypes.c_ubyte * 32),
    ]


def scsi_in(handle, cdb, length):
    """Vendor-Kommando senden und `length` Bytes lesen. Wie deviceUsb_Request."""
    if not 1 <= len(cdb) <= 16:
        raise ValueError("CDB muss 1 bis 16 Bytes lang sein")
    buf = ctypes.create_string_buffer(length)
    w = SPTDWB()
    w.sptd.Length = ctypes.sizeof(SPTD)
    w.sptd.PathId = 0
    w.sptd.TargetId = 1          # exakt wie das Original
    w.sptd.Lun = 0
    w.sptd.CdbLength = len(cdb)
    w.sptd.SenseInfoLength = 32
    w.sptd.DataIn = SCSI_IOCTL_DATA_IN
    w.sptd.DataTransferLength = length
    w.sptd.TimeOutValue = 5
    w.sptd.DataBuffer = ctypes.cast(buf, ctypes.c_void_p)
    w.sptd.SenseInfoOffset = SPTDWB.sense.offset
    for i, b in enumerate(cdb[:16]):
        w.sptd.Cdb[i] = b

    ret = wt.DWORD()
    ok = k32.DeviceIoControl(
        handle, IOCTL_SCSI_PASS_THROUGH_DIRECT,
        ctypes.byref(w), ctypes.sizeof(w),
        ctypes.byref(w), ctypes.sizeof(w),
        ctypes.byref(ret), None)
    if not ok:
        return None, ctypes.get_last_error(), None
    return buf.raw, 0, bytes(w.sense)


def open_drive(letter):
    h = k32.CreateFileW(
        f"\\\\.\\{letter}:", GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    return None if h == INVALID_HANDLE else h


def clean_ascii(data):
    return data.decode("ascii", errors="replace").rstrip(" \0")


def print_standard_scsi_info(handle):
    """Read standard SCSI identity pages; these commands cannot write media."""
    print("\n  Standard-SCSI (nur lesend):")
    inquiry, err, sense = scsi_in(handle, bytes([0x12, 0, 0, 0, 96, 0]), 96)
    if inquiry is None:
        print(f"    INQUIRY fehlgeschlagen: Windows-Fehler {err}")
    else:
        print(f"    Typ         : 0x{inquiry[0] & 0x1f:02x}")
        print(f"    Removable   : {bool(inquiry[1] & 0x80)}")
        print(f"    Vendor      : {clean_ascii(inquiry[8:16]) or '-'}")
        print(f"    Product     : {clean_ascii(inquiry[16:32]) or '-'}")
        print(f"    Revision    : {clean_ascii(inquiry[32:36]) or '-'}")
        print(f"    Rohantwort  : {inquiry.hex()}")

    for page, label in ((0x00, "VPD-Seiten"), (0x80, "Seriennummer"), (0x83, "Device-ID")):
        cdb = bytes([0x12, 1, page, 0, 0xFF, 0])
        data, err, sense = scsi_in(handle, cdb, 255)
        if data is None:
            print(f"    {label:12}: nicht unterstützt (Windows-Fehler {err})")
            continue
        page_length = int.from_bytes(data[2:4], "big")
        payload = data[4:4 + min(page_length, len(data) - 4)]
        if page == 0x00:
            value = ", ".join(f"0x{x:02x}" for x in payload) or "-"
        elif page == 0x80:
            value = clean_ascii(payload) or "-"
        else:
            value = payload.hex() or "-"
        print(f"    {label:12}: {value}")

    capacity, err, sense = scsi_in(handle, bytes([0x25] + [0] * 9), 8)
    if capacity is not None:
        last_lba = int.from_bytes(capacity[:4], "big")
        block_size = int.from_bytes(capacity[4:8], "big")
        print(f"    Kapazität   : last_LBA=0x{last_lba:08x}, Block={block_size}")

    read10 = bytes([0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0])
    block, err, sense = scsi_in(handle, read10, 512)
    if block is not None:
        sense_key = sense[2] & 0x0F if sense and len(sense) > 2 else 0
        asc = sense[12] if sense and len(sense) > 12 else 0
        print(f"    READ(10) LBA0: nonzero={sum(bool(x) for x in block)}, "
              f"SenseKey=0x{sense_key:02x}, ASC=0x{asc:02x}")


def probe(letter, extended=False):
    h = open_drive(letter)
    if h is None:
        err = ctypes.get_last_error()
        if err == 5:
            print(f"{letter}:  Zugriff verweigert — Skript als Administrator starten")
        return False

    try:
        info, err, sense = scsi_in(h, CDB_INFO, 20)
        if info is None:
            return False

        hwid = info[0:16]
        ver = info[0x10] | (info[0x11] << 8)
        if ver == 0 and hwid == b"\x00" * 16:
            return False   # antwortet, ist aber nicht unser Geraet

        print(f"\n=== Manba One DFU gefunden auf {letter}: ===")
        print(f"  Hardware-ID : {hwid.hex()}")
        print(f"  Version     : {ver}  ->  v{ver // 100}.{ver % 100:02d}")
        print(f"  Rohantwort  : {info.hex()}")

        st, err, sense = scsi_in(h, CDB_STATUS, 20)
        if st is not None:
            print(f"  Status (F2) : 0x{st[0]:02x}  ({'OK' if st[0] == 0 else 'FEHLER'})")
            print(f"  Rohantwort  : {st.hex()}")

        if extended:
            print_standard_scsi_info(h)

        # Gegen die Firmware in der EXE vergleichen, falls vorhanden
        known_hwid = bytes.fromhex("a1ca51da724cb6103658c05d7d4e2055")
        known_ver = 221
        if hwid == known_hwid:
            print(f"\n  Passt zur Hardware-ID aus ManbaOne_V2.21.exe.")
            if ver == known_ver:
                print(f"  Bereits auf v2.21 — das Tool wuerde 'up to date' melden.")
            else:
                print(f"  Auf dem Geraet: v{ver // 100}.{ver % 100:02d}, "
                      f"in der EXE: v2.21 — Update waere moeglich.")
        else:
            print(f"\n  Hardware-ID weicht von ManbaOne_V2.21.exe ab "
                  f"({known_hwid.hex()}) — anderes Modell oder andere Revision.")
        return True
    finally:
        k32.CloseHandle(h)


def parse_drive(value):
    letter = value.strip().rstrip(":").upper()
    if len(letter) != 1 or letter not in string.ascii_uppercase:
        raise argparse.ArgumentTypeError("Laufwerk muss ein Buchstabe wie E oder E: sein")
    return letter


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Manba One im DFU-Modus mit ausschließlich F1/F2 abfragen"
    )
    parser.add_argument("drive", nargs="?", type=parse_drive,
                        help="optionaler Laufwerksbuchstabe, z. B. E:")
    parser.add_argument("--extended", action="store_true",
                        help="zusätzlich standardisierte SCSI-INQUIRY/VPD-Daten lesen")
    args = parser.parse_args(argv)
    if args.drive:
        letters = [args.drive]
    else:
        mask = k32.GetLogicalDrives()
        letters = [c for i, c in enumerate(string.ascii_uppercase) if mask & (1 << i)]

    print(f"Durchsuche: {', '.join(l + ':' for l in letters)}")
    found = any(probe(l, args.extended) for l in letters)
    if not found:
        print("\nKein Manba-DFU-Geraet gefunden.")
        print("Pruefen: Controller mit gedruecktem L3 einstecken, "
              "Skript als Administrator starten.")
    return 0 if found else 1


if __name__ == "__main__":
    raise SystemExit(main())
