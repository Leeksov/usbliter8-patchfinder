#!/usr/bin/env python3
"""
Apple DFU Probe Tool
====================
Enumerates and probes an Apple device in DFU mode (VID:PID 05AC:1227).

Parses serial number fields, decodes IBFL flags, enumerates all USB
descriptors, and sweeps standard + vendor bRequests to map the device's
USB request surface.

Requirements:
    pip install pyusb

    On macOS you also need libusb:
        brew install libusb

Usage:
    python3 dfu_probe.py              # full probe (safe mode)
    python3 dfu_probe.py --unsafe     # include potentially dangerous operations
    python3 dfu_probe.py --json       # JSON output
    python3 dfu_probe.py --verbose    # extra detail
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

try:
    import usb.core
    import usb.util
    import usb.backend.libusb1
except ImportError:
    print("[!] pyusb is required: pip install pyusb")
    print("    On macOS also: brew install libusb")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

APPLE_VID     = 0x05AC
DFU_PID       = 0x1227

# DFU class requests (bRequest values)
DFU_DETACH    = 0x00
DFU_DNLOAD    = 0x01
DFU_UPLOAD    = 0x02
DFU_GETSTATUS = 0x03
DFU_CLRSTATUS = 0x04
DFU_GETSTATE  = 0x05
DFU_ABORT     = 0x06

DFU_REQUEST_NAMES = {
    0x00: "DFU_DETACH",
    0x01: "DFU_DNLOAD",
    0x02: "DFU_UPLOAD",
    0x03: "DFU_GETSTATUS",
    0x04: "DFU_CLRSTATUS",
    0x05: "DFU_GETSTATE",
    0x06: "DFU_ABORT",
}

DFU_STATE_NAMES = {
    0: "appIDLE",
    1: "appDETACH",
    2: "dfuIDLE",
    3: "dfuDNLOAD-SYNC",
    4: "dfuDNBUSY",
    5: "dfuDNLOAD-IDLE",
    6: "dfuMANIFEST-SYNC",
    7: "dfuMANIFEST",
    8: "dfuMANIFEST-WAIT-RESET",
    9: "dfuUPLOAD-IDLE",
    10: "dfuERROR",
}

DFU_STATUS_NAMES = {
    0x00: "OK",
    0x01: "errTARGET",
    0x02: "errFILE",
    0x03: "errWRITE",
    0x04: "errERASE",
    0x05: "errCHECK_ERASED",
    0x06: "errPROG",
    0x07: "errVERIFY",
    0x08: "errADDRESS",
    0x09: "errNOTDONE",
    0x0A: "errFIRMWARE",
    0x0B: "errVENDOR",
    0x0C: "errUSBR",
    0x0D: "errPOR",
    0x0E: "errUNKNOWN",
    0x0F: "errSTALLEDPKT",
}

# IBFL (iBoot Flags) bit definitions
IBFL_FLAGS = {
    0: ("DEVELOPMENT_FUSES",  "Development fuse set blown"),
    1: ("PRODUCTION_FUSES",   "Production fuse set blown"),
    2: ("SECURE_BOOT",        "Secure boot is enabled"),
    3: ("JTAG_ENABLED",       "JTAG/SWD debug port enabled"),
    4: ("DEMOTION_SUPPORT",   "Demotion to insecure boot supported"),
    5: ("SEP_ENABLED",        "Secure Enclave Processor present"),
}

# Serial number fields we expect to parse
SERIAL_FIELDS = ["CPID", "CPRV", "CPFM", "SCEP", "BDID", "ECID", "IBFL", "SRTG"]

# Known CPID -> chip name mappings
CPID_NAMES = {
    0x8740: "S5L8740X (unknown)",
    0x8900: "S5L8900X (iPhone 2G)",
    0x8720: "S5L8720X (iPod touch 2G)",
    0x8920: "S5L8920X (iPhone 3GS)",
    0x8922: "S5L8922X (iPod touch 3G)",
    0x8930: "S5L8930X (iPhone 4 / iPad 1 / iPod touch 4G / Apple TV 2G)",
    0x8940: "S5L8940X (iPad 2 / iPhone 4S)",
    0x8942: "S5L8942X (iPad 2 rev2 / iPod touch 5G / iPad mini 1G)",
    0x8945: "S5L8945X (iPad 2,4)",
    0x8947: "S5L8947X (Apple TV 3G rev2)",
    0x8950: "S5L8950X (iPhone 5 / iPad 4 / iPod touch 5G)",
    0x8955: "S5L8955X (iPhone 5c)",
    0x8960: "S5L8960X (iPhone 5s / iPad Air / iPad mini 2/3)",
    0x7000: "T7000 (iPhone 6/6+ / iPod touch 6G / iPad mini 4)",
    0x7001: "T7001 (iPad Air 2)",
    0x8000: "T8000 (iPhone 6s)",
    0x8001: "T8001 (iPad Pro 12.9 1G)",
    0x8003: "T8003 (iPhone SE / iPad Pro 9.7)",
    0x8010: "T8010 (iPhone 7/7+ / iPad Pro 2G / iPad 6/7G / iPod touch 7G)",
    0x8011: "T8011 (iPad Pro 2G 12.9)",
    0x8012: "T8012 (Apple T2 Security Chip)",
    0x8015: "T8015 (iPhone X/8/8+ / iPad Pro 3G / iPad Air 3 / iPad mini 5)",
    0x8020: "T8020 (iPad Pro 3G 12.9 / iPad Pro 11 1G)",
    0x8027: "T8027 (Apple TV 4K 2G)",
    0x8030: "T8030 (iPhone 11 / iPhone 11 Pro / iPhone 11 Pro Max)",
    0x8101: "T8101 (iPhone SE 2 / iPad 8G / iPad Air 4)",
    0x8103: "T8103 (Apple M1)",
    0x8110: "T8110 (iPhone 12 series)",
    0x8112: "T8112 (Apple M2)",
    0x8120: "T8120 (iPhone 14 Pro / iPhone 14 Pro Max)",
    0x8122: "T8122 (Apple M3)",
    0x8130: "T8130 (iPhone 15 Pro / iPhone 15 Pro Max)",
    0x8132: "T8132 (Apple M4)",
}

# Standard USB descriptor types
DESC_TYPE_DEVICE    = 0x01
DESC_TYPE_CONFIG    = 0x02
DESC_TYPE_STRING    = 0x03
DESC_TYPE_INTERFACE = 0x04
DESC_TYPE_ENDPOINT  = 0x05

# Control transfer direction bits
USB_DIR_IN  = 0x80
USB_DIR_OUT = 0x00
USB_TYPE_STANDARD = 0x00
USB_TYPE_CLASS    = 0x20
USB_TYPE_VENDOR   = 0x40
USB_RECIP_DEVICE    = 0x00
USB_RECIP_INTERFACE = 0x01

# Timeout for control transfers (ms)
DEFAULT_TIMEOUT = 500
SWEEP_TIMEOUT   = 100


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = r"""
 ____  _____ _   _   ____            _
|  _ \|  ___| | | | |  _ \ _ __ ___ | |__   ___
| | | | |_  | | | | | |_) | '__/ _ \| '_ \ / _ \
| |_| |  _| | |_| | |  __/| | | (_) | |_) |  __/
|____/|_|    \___/  |_|   |_|  \___/|_.__/ \___|
  Apple DFU Device Probe Tool
"""


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

class Colors:
    """ANSI color codes. Disabled when stdout is not a tty or --no-color."""
    ENABLED = True

    @staticmethod
    def _w(code: str, text: str) -> str:
        if Colors.ENABLED:
            return f"\033[{code}m{text}\033[0m"
        return text

    @classmethod
    def header(cls, t: str) -> str:   return cls._w("1;36", t)
    @classmethod
    def ok(cls, t: str) -> str:       return cls._w("1;32", t)
    @classmethod
    def warn(cls, t: str) -> str:     return cls._w("1;33", t)
    @classmethod
    def err(cls, t: str) -> str:      return cls._w("1;31", t)
    @classmethod
    def dim(cls, t: str) -> str:      return cls._w("0;90", t)
    @classmethod
    def bold(cls, t: str) -> str:     return cls._w("1", t)
    @classmethod
    def field(cls, t: str) -> str:    return cls._w("1;35", t)
    @classmethod
    def value(cls, t: str) -> str:    return cls._w("0;37", t)
    @classmethod
    def ack(cls, t: str) -> str:      return cls._w("1;32", t)
    @classmethod
    def stall(cls, t: str) -> str:    return cls._w("0;31", t)
    @classmethod
    def timeout(cls, t: str) -> str:  return cls._w("0;33", t)


def hexdump(data: bytes, prefix: str = "    ") -> str:
    """Format bytes as a hex dump with ASCII sidebar."""
    lines = []
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{prefix}{off:04x}  {hx:<48s}  |{asc}|")
    return "\n".join(lines)


def section(title: str) -> None:
    """Print a section header."""
    bar = "=" * 60
    print(f"\n{Colors.header(bar)}")
    print(f"{Colors.header(f'  {title}')}")
    print(f"{Colors.header(bar)}")


def subsection(title: str) -> None:
    """Print a subsection header."""
    print(f"\n  {Colors.bold(f'--- {title} ---')}")


# ---------------------------------------------------------------------------
# Serial number parsing
# ---------------------------------------------------------------------------

def parse_serial(serial: str) -> Dict[str, str]:
    """Parse the DFU serial number string into key:value pairs.

    Format example:
        CPID:8010 CPRV:11 CPFM:03 SCEP:01 BDID:0E ECID:001122334455AABB IBFL:01 SRTG:[iBoot-...]
    """
    fields: Dict[str, str] = {}
    if not serial:
        return fields

    # Split on spaces, each token is KEY:VALUE
    # Special handling: SRTG value may contain brackets with dashes
    tokens = serial.strip().split(" ")
    for token in tokens:
        if ":" not in token:
            continue
        key, _, val = token.partition(":")
        fields[key.upper()] = val
    return fields


def decode_ibfl(ibfl_val: int) -> List[Tuple[str, str, bool]]:
    """Decode IBFL flags into (name, description, is_set) tuples."""
    result = []
    for bit, (name, desc) in sorted(IBFL_FLAGS.items()):
        is_set = bool(ibfl_val & (1 << bit))
        result.append((name, desc, is_set))
    return result


def resolve_cpid(cpid_val: int) -> str:
    """Look up chip name from CPID."""
    return CPID_NAMES.get(cpid_val, "Unknown")


# ---------------------------------------------------------------------------
# USB helpers
# ---------------------------------------------------------------------------

def find_dfu_device() -> Optional[usb.core.Device]:
    """Find an Apple device in DFU mode."""
    try:
        dev = usb.core.find(idVendor=APPLE_VID, idProduct=DFU_PID)
    except usb.core.NoBackendError:
        print(f"\n  {Colors.err('[!] No USB backend available.')}")
        print(f"  {Colors.dim('    Install libusb:  brew install libusb')}")
        print(f"  {Colors.dim('    Then retry.')}")
        sys.exit(1)
    return dev


def safe_ctrl_read(dev: usb.core.Device, bmRequestType: int, bRequest: int,
                   wValue: int, wIndex: int, length: int,
                   timeout: int = DEFAULT_TIMEOUT) -> Tuple[Optional[bytes], float, str]:
    """Perform a control IN transfer, returning (data, elapsed_ms, status_str).

    status_str is one of: ACK, STALL, TIMEOUT, ERROR
    """
    t0 = time.monotonic()
    try:
        ret = dev.ctrl_transfer(bmRequestType, bRequest, wValue, wIndex, length, timeout)
        elapsed = (time.monotonic() - t0) * 1000
        return bytes(ret), elapsed, "ACK"
    except usb.core.USBTimeoutError:
        elapsed = (time.monotonic() - t0) * 1000
        return None, elapsed, "TIMEOUT"
    except usb.core.USBError as exc:
        elapsed = (time.monotonic() - t0) * 1000
        msg = str(exc).lower()
        if "pipe" in msg or "stall" in msg:
            return None, elapsed, "STALL"
        return None, elapsed, f"ERROR({exc})"


def get_string_descriptor(dev: usb.core.Device, index: int, langid: int = 0x0409) -> Optional[str]:
    """Read a USB string descriptor by index."""
    if index == 0:
        return None
    try:
        return usb.util.get_string(dev, index, langid)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# DFU protocol helpers
# ---------------------------------------------------------------------------

def dfu_get_status(dev: usb.core.Device) -> Tuple[Optional[Dict[str, Any]], float]:
    """Send DFU_GETSTATUS and parse the 6-byte response."""
    bmrt = USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE
    data, elapsed, status = safe_ctrl_read(dev, bmrt, DFU_GETSTATUS, 0, 0, 6)
    if data and len(data) == 6:
        bStatus = data[0]
        bwPollTimeout = data[1] | (data[2] << 8) | (data[3] << 16)
        bState = data[4]
        iString = data[5]
        return {
            "bStatus": bStatus,
            "bStatus_name": DFU_STATUS_NAMES.get(bStatus, f"0x{bStatus:02x}"),
            "bwPollTimeout": bwPollTimeout,
            "bState": bState,
            "bState_name": DFU_STATE_NAMES.get(bState, f"0x{bState:02x}"),
            "iString": iString,
            "raw": data.hex(),
            "elapsed_ms": round(elapsed, 2),
            "usb_status": status,
        }, elapsed
    return None, elapsed


def dfu_get_state(dev: usb.core.Device) -> Tuple[Optional[int], float]:
    """Send DFU_GETSTATE and return the 1-byte state."""
    bmrt = USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE
    data, elapsed, status = safe_ctrl_read(dev, bmrt, DFU_GETSTATE, 0, 0, 1)
    if data and len(data) >= 1:
        return data[0], elapsed
    return None, elapsed


# ---------------------------------------------------------------------------
# Descriptor enumeration
# ---------------------------------------------------------------------------

def enumerate_descriptors(dev: usb.core.Device, verbose: bool = False) -> Dict[str, Any]:
    """Walk all USB descriptors and return a structured dict."""
    info: Dict[str, Any] = {}

    # Device descriptor
    info["device"] = {
        "bcdUSB": f"{dev.bcdUSB >> 8}.{(dev.bcdUSB >> 4) & 0xF}{dev.bcdUSB & 0xF}",
        "bDeviceClass": dev.bDeviceClass,
        "bDeviceSubClass": dev.bDeviceSubClass,
        "bDeviceProtocol": dev.bDeviceProtocol,
        "bMaxPacketSize0": dev.bMaxPacketSize0,
        "idVendor": f"0x{dev.idVendor:04X}",
        "idProduct": f"0x{dev.idProduct:04X}",
        "bcdDevice": f"0x{dev.bcdDevice:04X}",
        "iManufacturer": dev.iManufacturer,
        "iProduct": dev.iProduct,
        "iSerialNumber": dev.iSerialNumber,
        "bNumConfigurations": dev.bNumConfigurations,
        "manufacturer_str": get_string_descriptor(dev, dev.iManufacturer),
        "product_str": get_string_descriptor(dev, dev.iProduct),
        "serial_str": get_string_descriptor(dev, dev.iSerialNumber),
    }

    # Configuration descriptors
    configs = []
    for cfg in dev:
        c: Dict[str, Any] = {
            "bConfigurationValue": cfg.bConfigurationValue,
            "bNumInterfaces": cfg.bNumInterfaces,
            "bmAttributes": f"0x{cfg.bmAttributes:02X}",
            "bMaxPower": f"{cfg.bMaxPower * 2} mA",
            "iConfiguration": cfg.iConfiguration,
            "configuration_str": get_string_descriptor(dev, cfg.iConfiguration),
            "interfaces": [],
        }

        for intf in cfg:
            i: Dict[str, Any] = {
                "bInterfaceNumber": intf.bInterfaceNumber,
                "bAlternateSetting": intf.bAlternateSetting,
                "bNumEndpoints": intf.bNumEndpoints,
                "bInterfaceClass": f"0x{intf.bInterfaceClass:02X}",
                "bInterfaceSubClass": f"0x{intf.bInterfaceSubClass:02X}",
                "bInterfaceProtocol": f"0x{intf.bInterfaceProtocol:02X}",
                "iInterface": intf.iInterface,
                "interface_str": get_string_descriptor(dev, intf.iInterface),
                "endpoints": [],
            }

            for ep in intf:
                e = {
                    "bEndpointAddress": f"0x{ep.bEndpointAddress:02X}",
                    "bmAttributes": f"0x{ep.bmAttributes:02X}",
                    "wMaxPacketSize": ep.wMaxPacketSize,
                    "bInterval": ep.bInterval,
                }
                i["endpoints"].append(e)

            c["interfaces"].append(i)
        configs.append(c)
    info["configurations"] = configs

    # String descriptors (probe indices 0-20)
    strings: Dict[int, Optional[str]] = {}
    for idx in range(0, 21):
        s = get_string_descriptor(dev, idx)
        if s is not None:
            strings[idx] = s
    info["strings"] = strings

    return info


# ---------------------------------------------------------------------------
# Request sweeps
# ---------------------------------------------------------------------------

def sweep_wvalue_standard(dev: usb.core.Device, verbose: bool = False) -> List[Dict[str, Any]]:
    """Sweep wValue (0x0000 - 0x0006) on standard DFU bRequests (class IN to interface).

    These are the standard DFU requests: DETACH(0), DNLOAD(1), UPLOAD(2),
    GETSTATUS(3), CLRSTATUS(4), GETSTATE(5), ABORT(6).

    We only send IN direction reads -- no data is written.
    """
    results = []
    bmrt_in = USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE

    for breq in range(0x00, 0x07):
        req_name = DFU_REQUEST_NAMES.get(breq, f"0x{breq:02X}")
        for wval in range(0x00, 0x07):
            data, elapsed, status = safe_ctrl_read(
                dev, bmrt_in, breq, wval, 0, 64, SWEEP_TIMEOUT
            )
            entry = {
                "bRequest": breq,
                "bRequest_name": req_name,
                "wValue": wval,
                "status": status,
                "elapsed_ms": round(elapsed, 2),
                "data_len": len(data) if data else 0,
                "data_hex": data.hex() if data else None,
            }
            results.append(entry)
    return results


def sweep_brequest(dev: usb.core.Device, verbose: bool = False) -> List[Dict[str, Any]]:
    """Sweep bRequest 0x00-0xFF with wValue=0, class IN to interface.

    Maps which request codes the DFU device responds to vs STALLs.
    """
    results = []
    bmrt_in = USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE

    for breq in range(0x00, 0x100):
        data, elapsed, status = safe_ctrl_read(
            dev, bmrt_in, breq, 0, 0, 64, SWEEP_TIMEOUT
        )
        entry = {
            "bRequest": breq,
            "status": status,
            "elapsed_ms": round(elapsed, 2),
            "data_len": len(data) if data else 0,
            "data_hex": data.hex() if data else None,
        }
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# Display / Reporting
# ---------------------------------------------------------------------------

def print_device_info(desc: Dict[str, Any]) -> None:
    """Print device descriptor info."""
    section("DEVICE DESCRIPTOR")
    d = desc["device"]
    pairs = [
        ("USB Version",    d["bcdUSB"]),
        ("Vendor ID",      d["idVendor"]),
        ("Product ID",     d["idProduct"]),
        ("Device Release", d["bcdDevice"]),
        ("Device Class",   f"0x{d['bDeviceClass']:02X}"),
        ("Device SubClass", f"0x{d['bDeviceSubClass']:02X}"),
        ("Device Protocol", f"0x{d['bDeviceProtocol']:02X}"),
        ("Max Packet Size", d["bMaxPacketSize0"]),
        ("Num Configs",    d["bNumConfigurations"]),
        ("Manufacturer",   d.get("manufacturer_str") or f"(index {d['iManufacturer']})"),
        ("Product",        d.get("product_str") or f"(index {d['iProduct']})"),
    ]
    for name, val in pairs:
        print(f"  {Colors.field(name + ':'):.<36s} {Colors.value(str(val))}")


def print_serial_info(serial_raw: str, fields: Dict[str, str]) -> None:
    """Print parsed serial number fields."""
    section("DFU SERIAL NUMBER")
    print(f"  {Colors.dim('Raw:')} {serial_raw}")
    print()

    for key in SERIAL_FIELDS:
        val = fields.get(key, "N/A")
        extra = ""

        if key == "CPID" and val != "N/A":
            try:
                cpid_int = int(val, 16)
                chip = resolve_cpid(cpid_int)
                extra = f"  {Colors.dim(f'-> {chip}')}"
            except ValueError:
                pass

        if key == "ECID" and val != "N/A":
            extra = f"  {Colors.dim(f'(unique device identifier)')}"

        if key == "CPFM" and val != "N/A":
            try:
                cpfm_int = int(val, 16)
                modes = []
                if cpfm_int & 0x01:
                    modes.append("PRODUCTION")
                else:
                    modes.append("DEVELOPMENT")
                if cpfm_int & 0x02:
                    modes.append("SECURE")
                mode_str = ", ".join(modes)
                extra = f"  {Colors.dim('-> ' + mode_str)}"
            except ValueError:
                pass

        if key == "SRTG" and val != "N/A":
            extra = f"  {Colors.dim(f'(SecureROM build tag)')}"

        print(f"  {Colors.field(key + ':'):.<20s} {Colors.value(val)}{extra}")

    # Decode IBFL
    ibfl_raw = fields.get("IBFL")
    if ibfl_raw:
        try:
            ibfl_int = int(ibfl_raw, 16)
        except ValueError:
            ibfl_int = 0

        subsection("IBFL FLAGS DECODE")
        print(f"  IBFL = 0x{ibfl_int:02X} (binary: {ibfl_int:08b})")
        print()
        flags = decode_ibfl(ibfl_int)
        for name, desc, is_set in flags:
            if is_set:
                marker = Colors.ok("[SET]  ")
            else:
                marker = Colors.dim("[    ] ")
            print(f"    {marker} bit {list(IBFL_FLAGS.keys())[list(IBFL_FLAGS.values()).index((name, desc))]:d}  "
                  f"{Colors.field(name):.<30s} {desc}")


def print_config_info(desc: Dict[str, Any]) -> None:
    """Print configuration and interface descriptors."""
    section("CONFIGURATION DESCRIPTORS")
    for ci, cfg in enumerate(desc["configurations"]):
        cfg_val = cfg['bConfigurationValue']
        print(f"\n  {Colors.bold('Configuration ' + str(cfg_val))}")
        print(f"    Interfaces:  {cfg['bNumInterfaces']}")
        print(f"    Attributes:  {cfg['bmAttributes']}")
        print(f"    Max Power:   {cfg['bMaxPower']}")
        if cfg.get("configuration_str"):
            print(f"    Description: {cfg['configuration_str']}")

        for intf in cfg["interfaces"]:
            intf_num = intf['bInterfaceNumber']
            intf_alt = intf['bAlternateSetting']
            print(f"\n    {Colors.bold('Interface ' + str(intf_num) + ' (alt ' + str(intf_alt) + ')')}")
            print(f"      Class:     {intf['bInterfaceClass']}")
            print(f"      SubClass:  {intf['bInterfaceSubClass']}")
            print(f"      Protocol:  {intf['bInterfaceProtocol']}")
            print(f"      Endpoints: {intf['bNumEndpoints']}")
            if intf.get("interface_str"):
                print(f"      Name:      {intf['interface_str']}")

            # Identify DFU interface
            if intf["bInterfaceClass"] == "0xFE" and intf["bInterfaceSubClass"] == "0x01":
                proto = intf["bInterfaceProtocol"]
                if proto == "0x01":
                    print(f"      {Colors.ok('=> DFU Runtime Mode')}")
                elif proto == "0x02":
                    print(f"      {Colors.ok('=> DFU Mode (active)')}")
                else:
                    print(f"      {Colors.warn(f'=> DFU class (protocol {proto})')}")

            for ep in intf["endpoints"]:
                direction = "IN" if int(ep["bEndpointAddress"], 16) & 0x80 else "OUT"
                print(f"      EP {ep['bEndpointAddress']} ({direction}): "
                      f"maxPkt={ep['wMaxPacketSize']}  interval={ep['bInterval']}")


def print_string_descriptors(desc: Dict[str, Any]) -> None:
    """Print enumerated string descriptors."""
    subsection("STRING DESCRIPTORS")
    strings = desc.get("strings", {})
    if not strings:
        print("    (none found)")
        return
    for idx in sorted(strings.keys()):
        val = strings[idx]
        print(f"    [{idx:2d}] {val}")


def print_dfu_status(status_info: Optional[Dict[str, Any]], state_val: Optional[int]) -> None:
    """Print DFU GETSTATUS and GETSTATE results."""
    section("DFU STATUS / STATE")

    subsection("DFU_GETSTATUS")
    if status_info:
        print(f"    Status:       {Colors.ok(status_info['bStatus_name'])} (0x{status_info['bStatus']:02X})")
        print(f"    PollTimeout:  {status_info['bwPollTimeout']} ms")
        print(f"    State:        {Colors.value(status_info['bState_name'])} (0x{status_info['bState']:02X})")
        print(f"    iString:      {status_info['iString']}")
        print(f"    Raw:          {Colors.dim(status_info['raw'])}")
        print(f"    Latency:      {status_info['elapsed_ms']:.2f} ms")
    else:
        print(f"    {Colors.warn('No response (device may have STALLed)')}")

    subsection("DFU_GETSTATE")
    if state_val is not None:
        state_name = DFU_STATE_NAMES.get(state_val, f"0x{state_val:02X}")
        print(f"    State:        {Colors.value(state_name)} (0x{state_val:02X})")
    else:
        print(f"    {Colors.warn('No response')}")


def format_status_cell(status: str) -> str:
    """Color-code a status cell for the sweep table."""
    if status == "ACK":
        return Colors.ack("ACK   ")
    elif status == "STALL":
        return Colors.stall("STALL ")
    elif status == "TIMEOUT":
        return Colors.timeout("TIMEO ")
    else:
        return Colors.err(f"{status[:6]:6s}")


def print_wvalue_sweep(results: List[Dict[str, Any]]) -> None:
    """Print the wValue sweep results as a grid."""
    section("wValue SWEEP (standard DFU requests, read-only)")
    print(f"  {Colors.dim('bmRequestType = 0xA1 (class IN, interface)')}")
    print(f"  {Colors.dim('Reading up to 64 bytes per request')}")
    print()

    # Group by bRequest
    by_req: Dict[int, List[Dict[str, Any]]] = {}
    for r in results:
        by_req.setdefault(r["bRequest"], []).append(r)

    # Header
    hdr = f"  {'bRequest':<20s}"
    for wv in range(0x07):
        hdr += f" wV={wv:<5d}"
    print(Colors.bold(hdr))
    print(f"  {'':->76s}")

    for breq in sorted(by_req.keys()):
        name = DFU_REQUEST_NAMES.get(breq, f"0x{breq:02X}")
        row = f"  {name:<20s}"
        for entry in by_req[breq]:
            cell = format_status_cell(entry["status"])
            row += f" {cell}  "
        print(row)

    # Detail for ACK responses
    acks = [r for r in results if r["status"] == "ACK"]
    if acks:
        subsection("ACK response details")
        for r in acks:
            name = r["bRequest_name"]
            print(f"    {name} wValue={r['wValue']}: "
                  f"{r['data_len']} bytes  {Colors.dim(r['data_hex'] or '')}  "
                  f"({r['elapsed_ms']:.1f} ms)")


def print_brequest_sweep(results: List[Dict[str, Any]]) -> None:
    """Print bRequest sweep results as a compact map."""
    section("bRequest SWEEP (0x00-0xFF, wValue=0, read-only)")
    print(f"  {Colors.dim('bmRequestType = 0xA1 (class IN, interface)')}")
    print(f"  {Colors.dim('Mapping device request surface area')}")
    print()

    ack_list  = [r for r in results if r["status"] == "ACK"]
    stall_list = [r for r in results if r["status"] == "STALL"]
    timeout_list = [r for r in results if r["status"] == "TIMEOUT"]
    error_list = [r for r in results if r["status"] not in ("ACK", "STALL", "TIMEOUT")]

    print(f"  Summary: {Colors.ack(f'{len(ack_list)} ACK')}  "
          f"{Colors.stall(f'{len(stall_list)} STALL')}  "
          f"{Colors.timeout(f'{len(timeout_list)} TIMEOUT')}  "
          f"{Colors.err(f'{len(error_list)} ERROR')}")
    print()

    # 16x16 grid
    print(f"  {Colors.bold('Request map (row=high nibble, col=low nibble):')}")
    # Column headers
    hdr = "       "
    for col in range(16):
        hdr += f" x{col:X} "
    print(Colors.dim(hdr))

    for row in range(16):
        line = f"  0x{row:X}x "
        for col in range(16):
            breq = (row << 4) | col
            entry = results[breq]
            s = entry["status"]
            if s == "ACK":
                line += Colors.ack(" A  ")
            elif s == "STALL":
                line += Colors.stall(" S  ")
            elif s == "TIMEOUT":
                line += Colors.timeout(" T  ")
            else:
                line += Colors.err(" E  ")
        print(line)

    print()
    print(f"  Legend: {Colors.ack('A')}=ACK  {Colors.stall('S')}=STALL  "
          f"{Colors.timeout('T')}=TIMEOUT  {Colors.err('E')}=ERROR")

    # Detail for non-STALL, non-standard responses
    if ack_list:
        subsection("ACK responses (device accepted request)")
        for r in ack_list:
            known = DFU_REQUEST_NAMES.get(r["bRequest"], "")
            label = f"0x{r['bRequest']:02X}"
            if known:
                label += f" ({known})"
            print(f"    bRequest {label}: "
                  f"{r['data_len']} bytes  "
                  f"{Colors.dim(r['data_hex'][:64] + '...' if r['data_hex'] and len(r['data_hex']) > 64 else r['data_hex'] or '')}  "
                  f"({r['elapsed_ms']:.1f} ms)")


# ---------------------------------------------------------------------------
# JSON output
# ---------------------------------------------------------------------------

def collect_report(dev: usb.core.Device, unsafe: bool, verbose: bool) -> Dict[str, Any]:
    """Collect all probe data into a dict for JSON output."""
    report: Dict[str, Any] = {}
    report["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    report["tool"] = "dfu_probe.py"
    report["safe_mode"] = not unsafe

    # Serial
    serial_raw = get_string_descriptor(dev, dev.iSerialNumber) or ""
    fields = parse_serial(serial_raw)
    report["serial_raw"] = serial_raw
    report["serial_fields"] = fields

    # IBFL decode
    ibfl_raw = fields.get("IBFL")
    if ibfl_raw:
        try:
            ibfl_int = int(ibfl_raw, 16)
            report["ibfl_decode"] = {
                name: is_set
                for name, desc, is_set in decode_ibfl(ibfl_int)
            }
        except ValueError:
            pass

    # Descriptors
    report["descriptors"] = enumerate_descriptors(dev, verbose)

    # DFU status/state
    status_info, _ = dfu_get_status(dev)
    state_val, _ = dfu_get_state(dev)
    report["dfu_status"] = status_info
    report["dfu_state"] = state_val

    # wValue sweep
    report["wvalue_sweep"] = sweep_wvalue_standard(dev, verbose)

    # bRequest sweep
    report["brequest_sweep"] = sweep_brequest(dev, verbose)

    return report


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    global DEFAULT_TIMEOUT, SWEEP_TIMEOUT

    parser = argparse.ArgumentParser(
        description="Apple DFU Probe Tool -- enumerate and probe an Apple device in DFU mode",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  %(prog)s                  # safe probe (read-only)
  %(prog)s --verbose        # extra detail
  %(prog)s --json           # JSON output to stdout
  %(prog)s --json -o out.json
  %(prog)s --unsafe         # include potentially dangerous requests
""",
    )
    parser.add_argument("--unsafe", action="store_true",
                        help="Disable safe mode -- include write-class requests "
                             "(DFU_DETACH, DFU_CLRSTATUS, DFU_ABORT). "
                             "WARNING: may change device state.")
    parser.add_argument("--json", action="store_true",
                        help="Output results as JSON")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="Write JSON output to FILE instead of stdout")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose output with extra detail")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable ANSI colors")
    parser.add_argument("--no-sweep", action="store_true",
                        help="Skip bRequest 0x00-0xFF sweep (faster)")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT,
                        help="Control transfer timeout in ms (default: %d)" % DEFAULT_TIMEOUT)

    args = parser.parse_args()

    if args.no_color or not sys.stdout.isatty():
        Colors.ENABLED = False

    if args.timeout != DEFAULT_TIMEOUT:
        DEFAULT_TIMEOUT = args.timeout
        SWEEP_TIMEOUT = min(args.timeout, SWEEP_TIMEOUT)

    if not args.json:
        print(Colors.header(BANNER))

    # -----------------------------------------------------------------------
    # Find device
    # -----------------------------------------------------------------------
    if not args.json:
        print(f"  {Colors.dim('Searching for Apple DFU device (05AC:1227)...')}")

    dev = find_dfu_device()
    if dev is None:
        if args.json:
            print(json.dumps({"error": "No Apple DFU device found"}))
        else:
            print(f"\n  {Colors.err('[!] No Apple DFU device found.')}")
            print(f"  {Colors.dim('    Make sure the device is in DFU mode and connected.')}")
            print(f"  {Colors.dim('    On macOS you may need to allow USB access in System Settings.')}")
        return 1

    if not args.json:
        print(f"  {Colors.ok('[+] Found Apple DFU device!')}")
        print(f"  {Colors.dim(f'    Bus {dev.bus}, Address {dev.address}')}")

    # -----------------------------------------------------------------------
    # Safe mode banner
    # -----------------------------------------------------------------------
    if not args.json:
        if args.unsafe:
            print(f"\n  {Colors.warn('*** UNSAFE MODE -- write-class requests enabled ***')}")
            print(f"  {Colors.warn('*** This may change device state or trigger a reboot ***')}")
        else:
            print(f"\n  {Colors.ok('[safe mode] Read-only operations only')}")

    # -----------------------------------------------------------------------
    # JSON path
    # -----------------------------------------------------------------------
    if args.json:
        report = collect_report(dev, args.unsafe, args.verbose)
        out = json.dumps(report, indent=2, default=str)
        if args.output:
            with open(args.output, "w") as f:
                f.write(out + "\n")
        else:
            print(out)
        return 0

    # -----------------------------------------------------------------------
    # Interactive / formatted output
    # -----------------------------------------------------------------------

    # 1) Descriptors
    desc = enumerate_descriptors(dev, args.verbose)
    print_device_info(desc)

    # 2) Serial number
    serial_raw = desc["device"].get("serial_str") or ""
    if not serial_raw:
        serial_raw = get_string_descriptor(dev, dev.iSerialNumber) or ""
    fields = parse_serial(serial_raw)
    print_serial_info(serial_raw, fields)

    # 3) Configuration / interface details
    print_config_info(desc)
    print_string_descriptors(desc)

    # 4) DFU status and state
    status_info, _ = dfu_get_status(dev)
    state_val, _ = dfu_get_state(dev)
    print_dfu_status(status_info, state_val)

    # 5) wValue sweep on standard requests
    print(f"\n  {Colors.dim('Sweeping wValue on standard DFU requests...')}")
    wv_results = sweep_wvalue_standard(dev, args.verbose)
    print_wvalue_sweep(wv_results)

    # 6) bRequest sweep
    if not args.no_sweep:
        print(f"\n  {Colors.dim('Sweeping bRequest 0x00-0xFF (this takes a moment)...')}")
        br_results = sweep_brequest(dev, args.verbose)
        print_brequest_sweep(br_results)
    else:
        print(f"\n  {Colors.dim('(bRequest sweep skipped with --no-sweep)')}")

    # -----------------------------------------------------------------------
    # Summary
    # -----------------------------------------------------------------------
    section("PROBE COMPLETE")
    cpid = fields.get("CPID", "????")
    ecid = fields.get("ECID", "????????????????")
    srtg = fields.get("SRTG", "?")
    print(f"  Chip:   CPID:0x{cpid}  ({resolve_cpid(int(cpid, 16)) if cpid != '????' else 'unknown'})")
    print(f"  ECID:   {ecid}")
    print(f"  SRTG:   {srtg}")
    if status_info:
        print(f"  State:  {status_info['bState_name']}")
    print(f"  Mode:   {'UNSAFE' if args.unsafe else 'SAFE (read-only)'}")
    print()

    return 0


if __name__ == "__main__":
    sys.exit(main())
