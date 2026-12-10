"""Offline-Auflösung kryptischer Hardware-IDs (PCI, USB, ACPI) für unbekannte Geräte (z. B. Code 28)."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable, Optional

PCI_VENDORS: dict[str, str] = {
    "1002": "AMD / ATI",
    "1022": "AMD",
    "10DE": "NVIDIA",
    "8086": "Intel",
    "8087": "Intel",
    "10EC": "Realtek",
    "14E4": "Broadcom",
    "168C": "Qualcomm Atheros",
    "17CB": "Qualcomm",
    "1969": "Qualcomm Atheros",
    "1B21": "ASMedia",
    "1B4B": "Marvell",
    "104C": "Texas Instruments",
    "1033": "NEC / Renesas",
    "1912": "Renesas",
    "1106": "VIA",
    "1186": "D-Link",
    "11AB": "Marvell",
    "1217": "O2 Micro",
    "125B": "ASIX",
    "1344": "Micron",
    "144D": "Samsung",
    "15B7": "SanDisk / Western Digital",
    "1987": "Phison",
    "1C5C": "SK hynix",
    "1CC1": "ADATA",
    "1E0F": "Kioxia",
    "2646": "Kingston",
    "197B": "JMicron",
    "1B0A": "Pegatron",
    "1028": "Dell",
    "103C": "HP",
    "1043": "ASUS",
    "1458": "Gigabyte",
    "1462": "MSI",
    "1849": "ASRock",
    "17AA": "Lenovo",
    "104D": "Sony",
    "105B": "Foxconn",
    "106B": "Apple",
    "1095": "Silicon Image",
    "1179": "Toshiba",
    "12D8": "Pericom",
    "14C3": "MediaTek",
    "14E3": "MediaTek",
    "15AD": "VMware",
    "1AF4": "Red Hat / VirtIO",
    "1AB8": "Parallels",
    "1234": "QEMU / Bochs",
    "80EE": "VirtualBox",
    "1414": "Microsoft (Hyper-V)",
    "1D6A": "Aquantia / Marvell",
    "1E4B": "Maxio",
    "1E49": "ZHITAI / YMTC",
    "1F4B": "Solidigm",
    "10EE": "Xilinx / AMD",
    "1131": "NXP / Philips",
    "1180": "Ricoh",
    "14F1": "Conexant",
    "1102": "Creative",
    "13F6": "C-Media",
    "1AE0": "Google",
    "1D0F": "Amazon",
    "1B73": "Fresco Logic",
    "1A03": "ASPEED",
    "19E5": "Huawei",
    "1D94": "Hygon",
    "1E3E": "Zhaoxin",
    "10B5": "PLX / Broadcom",
    "111D": "Microsemi / Microchip",
    "1000": "Broadcom / LSI",
    "9005": "Adaptec / Microchip",
    "13B8": "Nokia",
    "1057": "Motorola",
    "192E": "Mellanox",
    "15B3": "Mellanox / NVIDIA",
    "1077": "QLogic / Marvell",
    "1137": "Cisco",
    "126F": "Silicon Motion",
    "152D": "JMicron",
    "1B85": "OCZ",
    "1D17": "Zhaoxin",
    "1D6C": "Intel / Habana",
}

USB_VENDORS: dict[str, str] = {
    "045E": "Microsoft",
    "046D": "Logitech",
    "04D9": "Holtek",
    "04E8": "Samsung",
    "04F2": "Chicony",
    "04F3": "Elan",
    "05AC": "Apple",
    "054C": "Sony",
    "057E": "Nintendo",
    "05E3": "Genesys Logic",
    "06CB": "Synaptics",
    "0763": "M-Audio",
    "0930": "Toshiba",
    "0951": "Kingston",
    "0A12": "Cambridge Silicon Radio (Bluetooth)",
    "0B05": "ASUS",
    "0BDA": "Realtek",
    "0CF3": "Qualcomm Atheros",
    "0DB0": "MSI",
    "0E8D": "MediaTek",
    "1038": "SteelSeries",
    "1050": "Yubico",
    "10C4": "Silicon Labs",
    "1235": "Focusrite",
    "13D3": "IMC Networks",
    "1462": "MSI",
    "1532": "Razer",
    "174C": "ASMedia",
    "17EF": "Lenovo",
    "18D1": "Google",
    "1A40": "Terminus",
    "1A86": "WCH (CH340/CH341 Seriell)",
    "1B1C": "Corsair",
    "1BCF": "Sunplus (Kamera)",
    "2040": "Hauppauge",
    "2109": "VIA Labs",
    "2341": "Arduino",
    "2516": "Cooler Master",
    "258A": "SINO WEALTH",
    "26CE": "ASRock",
    "27C6": "Goodix (Fingerabdruck)",
    "28DE": "Valve",
    "2A7A": "Casio",
    "2B01": "Elgato",
    "2DC8": "8BitDo",
    "31E3": "Wooting",
    "3297": "ZSA",
    "3434": "Keychron",
    "413C": "Dell",
    "8086": "Intel",
    "8087": "Intel (Bluetooth/WLAN)",
    "0403": "FTDI (USB-Seriell)",
    "0424": "Microchip / SMSC",
    "0461": "Primax",
    "047D": "Kensington",
    "04B4": "Cypress / Infineon",
    "04B8": "Epson",
    "04A9": "Canon",
    "03F0": "HP",
    "04F9": "Brother",
    "058F": "Alcor Micro (Kartenleser)",
    "0781": "SanDisk",
    "090C": "Silicon Motion",
    "0955": "NVIDIA",
    "0B95": "ASIX (USB-LAN)",
    "0C45": "Microdia / Sonix (Kamera)",
    "0FCE": "Sony Mobile",
    "1004": "LG",
    "12D1": "Huawei",
    "13FE": "Phison",
    "18A5": "Verbatim",
    "1908": "GEMBIRD",
    "22B8": "Motorola",
    "2717": "Xiaomi",
    "2A45": "Meizu",
    "2B7E": "LogiLink",
}

PCI_KNOWN_DEVICES: dict[tuple[str, str], str] = {
    ("8086", "A77D"): "Intel Management Engine Interface (MEI)",
    ("8086", "7A68"): "Intel Management Engine Interface (MEI)",
    ("8086", "7E70"): "Intel Management Engine Interface (MEI)",
    ("8086", "51E0"): "Intel Management Engine Interface (MEI)",
    ("8086", "43E0"): "Intel Management Engine Interface (MEI)",
    ("8086", "A360"): "Intel Management Engine Interface (MEI)",
    ("8086", "7A23"): "Intel SMBus-Controller",
    ("8086", "7A24"): "Intel SPI (Flash)-Controller",
    ("8086", "7AA3"): "Intel SMBus-Controller",
    ("8086", "51A3"): "Intel SMBus-Controller",
    ("8086", "51E8"): "Intel Serial IO I2C-Controller",
    ("8086", "51E9"): "Intel Serial IO I2C-Controller",
    ("8086", "7ACC"): "Intel Serial IO I2C-Controller",
    ("8086", "2725"): "Intel Wi-Fi 6E AX210",
    ("8086", "272B"): "Intel Wi-Fi 7 BE200",
    ("8086", "51F0"): "Intel Wi-Fi 6E AX211",
    ("8086", "7A70"): "Intel Wi-Fi 6E AX211",
    ("8086", "15F3"): "Intel Ethernet Controller I225-V",
    ("8086", "125C"): "Intel Ethernet Controller I226-V",
    ("1022", "1456"): "AMD Platform Security Processor (PSP / TPM)",
    ("1022", "1486"): "AMD Platform Security Processor (PSP / TPM)",
    ("1022", "14CA"): "AMD Platform Security Processor (PSP / TPM)",
    ("1022", "15C7"): "AMD Platform Security Processor (PSP / TPM)",
    ("1022", "1649"): "AMD Platform Security Processor (PSP / TPM)",
    ("1022", "14DE"): "AMD PCIe-Systemgerät (AMD Interface / Chipsatz)",
    ("1022", "790B"): "AMD SMBus-Chipsatztreiber",
    ("1022", "149C"): "AMD USB 3.10 eXtensible-Hostcontroller",
    ("1022", "14CD"): "AMD USB 3.10 eXtensible-Hostcontroller",
    ("1022", "15E0"): "AMD USB 3.10 eXtensible-Hostcontroller",
    ("1022", "43F7"): "AMD Chipsatz SATA/PCIe-Controller",
    ("10EC", "8125"): "Realtek 2.5GbE Gaming-Netzwerkcontroller",
    ("10EC", "8126"): "Realtek 5GbE Netzwerkcontroller",
    ("10EC", "8168"): "Realtek PCIe GbE Netzwerkcontroller",
    ("10EC", "C821"): "Realtek RTL8821CE WLAN-Adapter",
    ("10EC", "B852"): "Realtek RTL8852BE Wi-Fi 6 Adapter",
    ("10EC", "B85B"): "Realtek RTL8852CE Wi-Fi 6E Adapter",
    ("1B21", "2142"): "ASMedia USB 3.1/3.2 eXtensible-Hostcontroller",
    ("1B21", "1142"): "ASMedia USB 3.0 eXtensible-Hostcontroller",
    ("1B21", "0612"): "ASMedia SATA/AHCI-Controller",
    ("14C3", "7922"): "MediaTek RZ616 / MT7922 Wi-Fi 6E Adapter",
    ("14C3", "7961"): "MediaTek MT7921 Wi-Fi 6 Adapter",
    ("14C3", "0616"): "MediaTek Wi-Fi 6E Adapter",
}

NVIDIA_PCI_GPU_NAMES: dict[str, str] = {
    # Blackwell (RTX 50)
    "2B85": "NVIDIA GeForce RTX 5090",
    "2B87": "NVIDIA GeForce RTX 5090 D",
    "2C02": "NVIDIA GeForce RTX 5080",
    "2C05": "NVIDIA GeForce RTX 5070 Ti",
    "2F04": "NVIDIA GeForce RTX 5070",
    "2D04": "NVIDIA GeForce RTX 5060 Ti",
    "2D05": "NVIDIA GeForce RTX 5060",
    "2C18": "NVIDIA GeForce RTX 5090 Laptop GPU",
    "2C58": "NVIDIA GeForce RTX 5090 Laptop GPU",
    "2C19": "NVIDIA GeForce RTX 5080 Laptop GPU",
    "2C59": "NVIDIA GeForce RTX 5080 Laptop GPU",
    "2F18": "NVIDIA GeForce RTX 5070 Ti Laptop GPU",
    "2F58": "NVIDIA GeForce RTX 5070 Ti Laptop GPU",
    "2D18": "NVIDIA GeForce RTX 5070 Laptop GPU",
    "2D58": "NVIDIA GeForce RTX 5070 Laptop GPU",
    "2D19": "NVIDIA GeForce RTX 5060 Laptop GPU",
    "2D59": "NVIDIA GeForce RTX 5060 Laptop GPU",
    # Ada Lovelace (RTX 40)
    "2684": "NVIDIA GeForce RTX 4090",
    "2685": "NVIDIA GeForce RTX 4090 D",
    "2702": "NVIDIA GeForce RTX 4080 SUPER",
    "2704": "NVIDIA GeForce RTX 4080",
    "2705": "NVIDIA GeForce RTX 4070 Ti SUPER",
    "2782": "NVIDIA GeForce RTX 4070 Ti",
    "2783": "NVIDIA GeForce RTX 4070 SUPER",
    "2786": "NVIDIA GeForce RTX 4070",
    "2803": "NVIDIA GeForce RTX 4060 Ti",
    "2805": "NVIDIA GeForce RTX 4060 Ti",
    "2882": "NVIDIA GeForce RTX 4060",
    "2717": "NVIDIA GeForce RTX 4090 Laptop GPU",
    "2757": "NVIDIA GeForce RTX 4090 Laptop GPU",
    "27A0": "NVIDIA GeForce RTX 4080 Laptop GPU",
    "27E0": "NVIDIA GeForce RTX 4080 Laptop GPU",
    "2820": "NVIDIA GeForce RTX 4070 Laptop GPU",
    "2860": "NVIDIA GeForce RTX 4070 Laptop GPU",
    "28A0": "NVIDIA GeForce RTX 4060 Laptop GPU",
    "28E0": "NVIDIA GeForce RTX 4060 Laptop GPU",
    "28A1": "NVIDIA GeForce RTX 4050 Laptop GPU",
    "28E1": "NVIDIA GeForce RTX 4050 Laptop GPU",
    # Ampere (RTX 30)
    "2203": "NVIDIA GeForce RTX 3090 Ti",
    "2204": "NVIDIA GeForce RTX 3090",
    "2208": "NVIDIA GeForce RTX 3080 Ti",
    "2206": "NVIDIA GeForce RTX 3080",
    "2216": "NVIDIA GeForce RTX 3080",
    "220A": "NVIDIA GeForce RTX 3080",
    "2482": "NVIDIA GeForce RTX 3070 Ti",
    "2484": "NVIDIA GeForce RTX 3070",
    "2488": "NVIDIA GeForce RTX 3070",
    "2486": "NVIDIA GeForce RTX 3060 Ti",
    "2489": "NVIDIA GeForce RTX 3060 Ti",
    "24C9": "NVIDIA GeForce RTX 3060 Ti",
    "2503": "NVIDIA GeForce RTX 3060",
    "2504": "NVIDIA GeForce RTX 3060",
    "2544": "NVIDIA GeForce RTX 3060",
    "2507": "NVIDIA GeForce RTX 3050",
    "2508": "NVIDIA GeForce RTX 3050",
    "2582": "NVIDIA GeForce RTX 3050",
    "2584": "NVIDIA GeForce RTX 3050",
    "2420": "NVIDIA GeForce RTX 3080 Ti Laptop GPU",
    "2460": "NVIDIA GeForce RTX 3080 Ti Laptop GPU",
    "249C": "NVIDIA GeForce RTX 3080 Laptop GPU",
    "24DC": "NVIDIA GeForce RTX 3080 Laptop GPU",
    "249D": "NVIDIA GeForce RTX 3070 Laptop GPU",
    "24DD": "NVIDIA GeForce RTX 3070 Laptop GPU",
    "2520": "NVIDIA GeForce RTX 3060 Laptop GPU",
    "2560": "NVIDIA GeForce RTX 3060 Laptop GPU",
    "25A0": "NVIDIA GeForce RTX 3050 Ti Laptop GPU",
    "25E0": "NVIDIA GeForce RTX 3050 Ti Laptop GPU",
    "25A2": "NVIDIA GeForce RTX 3050 Laptop GPU",
    "25E2": "NVIDIA GeForce RTX 3050 Laptop GPU",
    # Turing (RTX 20 / GTX 16)
    "1E04": "NVIDIA GeForce RTX 2080 Ti",
    "1E07": "NVIDIA GeForce RTX 2080 Ti",
    "1E81": "NVIDIA GeForce RTX 2080 SUPER",
    "1E82": "NVIDIA GeForce RTX 2080",
    "1E87": "NVIDIA GeForce RTX 2080",
    "1E84": "NVIDIA GeForce RTX 2070 SUPER",
    "1F02": "NVIDIA GeForce RTX 2070",
    "1F07": "NVIDIA GeForce RTX 2070",
    "1F06": "NVIDIA GeForce RTX 2060 SUPER",
    "1F47": "NVIDIA GeForce RTX 2060 SUPER",
    "1F08": "NVIDIA GeForce RTX 2060",
    "1E89": "NVIDIA GeForce RTX 2060",
    "1F03": "NVIDIA GeForce RTX 2060",
    "2182": "NVIDIA GeForce GTX 1660 Ti",
    "21C4": "NVIDIA GeForce GTX 1660 SUPER",
    "2184": "NVIDIA GeForce GTX 1660",
    "2187": "NVIDIA GeForce GTX 1650 SUPER",
    "1F82": "NVIDIA GeForce GTX 1650",
    "1F0A": "NVIDIA GeForce GTX 1650",
    "2188": "NVIDIA GeForce GTX 1650",
    "1E90": "NVIDIA GeForce RTX 2080 Laptop GPU",
    "1ED0": "NVIDIA GeForce RTX 2080 Laptop GPU",
    "1F10": "NVIDIA GeForce RTX 2070 Laptop GPU",
    "1F50": "NVIDIA GeForce RTX 2070 Laptop GPU",
    "1F11": "NVIDIA GeForce RTX 2060 Laptop GPU",
    "1F15": "NVIDIA GeForce RTX 2060 Laptop GPU",
    "1F51": "NVIDIA GeForce RTX 2060 Laptop GPU",
    "2191": "NVIDIA GeForce GTX 1660 Ti Laptop GPU",
    "21D1": "NVIDIA GeForce GTX 1660 Ti Laptop GPU",
    "1F91": "NVIDIA GeForce GTX 1650 Laptop GPU",
    "1F95": "NVIDIA GeForce GTX 1650 Laptop GPU",
    # Pascal (GTX 10)
    "1B06": "NVIDIA GeForce GTX 1080 Ti",
    "1B80": "NVIDIA GeForce GTX 1080",
    "1B82": "NVIDIA GeForce GTX 1070 Ti",
    "1B81": "NVIDIA GeForce GTX 1070",
    "1C02": "NVIDIA GeForce GTX 1060",
    "1C03": "NVIDIA GeForce GTX 1060",
    "1C06": "NVIDIA GeForce GTX 1060",
    "1C82": "NVIDIA GeForce GTX 1050 Ti",
    "1C81": "NVIDIA GeForce GTX 1050",
    "1D01": "NVIDIA GeForce GT 1030",
    "1D02": "NVIDIA GeForce GT 1030",
    "1BA0": "NVIDIA GeForce GTX 1080 (Notebooks)",
    "1BE0": "NVIDIA GeForce GTX 1080 (Notebooks)",
    "1BA1": "NVIDIA GeForce GTX 1070 (Notebooks)",
    "1BE1": "NVIDIA GeForce GTX 1070 (Notebooks)",
    "1C20": "NVIDIA GeForce GTX 1060 (Notebooks)",
    "1C60": "NVIDIA GeForce GTX 1060 (Notebooks)",
    "1C8C": "NVIDIA GeForce GTX 1050 Ti (Notebooks)",
    "1C8D": "NVIDIA GeForce GTX 1050 Ti (Notebooks)",
    # Maxwell (GTX 900 / 750)
    "17C8": "NVIDIA GeForce GTX 980 Ti",
    "13C0": "NVIDIA GeForce GTX 980",
    "13C2": "NVIDIA GeForce GTX 970",
    "1401": "NVIDIA GeForce GTX 960",
    "1402": "NVIDIA GeForce GTX 950",
    "1380": "NVIDIA GeForce GTX 750 Ti",
    "1381": "NVIDIA GeForce GTX 750",
}

AMD_PCI_GPU_NAMES: dict[str, str] = {
    # RDNA 4 (RX 9000)
    "7550": "AMD Radeon RX 9070 XT",
    "7590": "AMD Radeon RX 9060 XT",
    # RDNA 3 (RX 7000 & iGPU)
    "744C": "AMD Radeon RX 7900 XTX",
    "747E": "AMD Radeon RX 7800 XT",
    "7480": "AMD Radeon RX 7600",
    "15BF": "AMD Radeon 780M",
    "15C8": "AMD Radeon 740M",
    "150E": "AMD Radeon 890M",
    "1586": "AMD Radeon 8060S",
    # RDNA 2 (RX 6000 & iGPU)
    "73BF": "AMD Radeon RX 6800 XT",
    "73DF": "AMD Radeon RX 6700 XT",
    "73FF": "AMD Radeon RX 6600 XT",
    "743F": "AMD Radeon RX 6500 XT",
    "164E": "AMD Radeon Graphics",
    "13C0": "AMD Radeon Graphics",
    "1681": "AMD Radeon 680M",
    # RDNA 1 (RX 5000)
    "731F": "AMD Radeon RX 5700 XT",
    "7340": "AMD Radeon RX 5500 XT",
    # Polaris / Vega
    "67DF": "AMD Radeon RX 580",
    "67FF": "AMD Radeon RX 560",
    "687F": "AMD Radeon RX Vega 64",
    "66AF": "AMD Radeon VII",
    "15DD": "AMD Radeon Vega Graphics",
    "15D8": "AMD Radeon Vega Graphics",
    "1636": "AMD Radeon Vega Graphics",
    "1638": "AMD Radeon Vega Graphics",
    "164C": "AMD Radeon Vega Graphics",
}

for _nv_dev, _nv_name in NVIDIA_PCI_GPU_NAMES.items():
    PCI_KNOWN_DEVICES.setdefault(("10DE", _nv_dev), _nv_name)
for _amd_dev, _amd_name in AMD_PCI_GPU_NAMES.items():
    PCI_KNOWN_DEVICES.setdefault(("1002", _amd_dev), _amd_name)

PCI_CLASS_CODES_DE: dict[str, str] = {
    "0101": "IDE-/Speichercontroller",
    "0104": "RAID-Speichercontroller",
    "0106": "SATA-/AHCI-Controller",
    "0108": "NVMe-SSD-Controller",
    "0200": "Ethernet-Netzwerkcontroller",
    "0280": "WLAN-/Drahtlos-Netzwerkcontroller",
    "0300": "Grafikkarte (VGA-Controller)",
    "0302": "3D-Grafikbeschleuniger",
    "0401": "Audiocontroller",
    "0403": "HD-Audio-Controller",
    "0500": "RAM-/Speichercontroller",
    "0600": "Host-Bridge / Chipsatz",
    "0601": "ISA-/LPC-Bridge (Chipsatz)",
    "0604": "PCIe-Bridge (Chipsatz)",
    "0780": "Kommunikationscontroller (z. B. Intel MEI)",
    "0805": "SD-Karten-Hostcontroller",
    "0880": "Systemperipherie / Chipsatz-Gerät",
    "0C03": "USB-Hostcontroller",
    "0C05": "SMBus-Chipsatzcontroller",
    "0C80": "Serieller Buscontroller (I2C/SPI)",
    "0D11": "Bluetooth-Controller",
    "1080": "Kryptografie- / Sicherheitsprozessor (PSP/TPM)",
    "1180": "Signalverarbeitungs- / Sensor-Controller",
}

ACPI_PREFIXES_DE: dict[str, str] = {
    "AMDI0010": "AMD Serial IO / I2C-Chipsatzcontroller",
    "AMDI0020": "AMD UART-Chipsatzcontroller",
    "AMDI0030": "AMD GPIO-Chipsatzcontroller",
    "AMDI0051": "AMD MicroPEP / Energieverwaltung",
    "AMDI0052": "AMD 3D V-Cache Performance Optimizer",
    "AMDI0060": "AMD Sensor-/Chipsatzgerät",
    "INT3400": "Intel Dynamic Platform & Thermal Framework (DPTF)",
    "INT3403": "Intel Temperatursensor (DPTF)",
    "INTC1040": "Intel Dynamic Tuning Technology",
    "INTC1055": "Intel Serial IO GPIO-Controller",
    "INTC1056": "Intel Serial IO GPIO-Controller",
    "INTC1070": "Intel Serial IO GPIO-Controller",
    "MSFT0101": "TPM 2.0 Sicherheitsmodul",
    "PNP0C09": "Embedded Controller (ACPI)",
    "PNP0C0A": "ACPI-Akku",
    "PNP0C14": "Windows Management Instrumentation (WMI-ACPI)",
    "ATK0110": "ASUS ACPI-Systemdienst",
    "ASUS": "ASUS System-/ACPI-Gerät",
}

_PCI_VEN_DEV_RE = re.compile(r"PCI\\VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})", re.IGNORECASE)
_PCI_CC_RE = re.compile(r"PCI\\CC_([0-9A-F]{4})", re.IGNORECASE)
_USB_VID_PID_RE = re.compile(r"USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})", re.IGNORECASE)
_ACPI_VEN_DEV_RE = re.compile(r"(?:ACPI|PNP)\\VEN_([A-Z0-9]{3,4})&DEV_([0-9A-F]{4})", re.IGNORECASE)
_ACPI_ID_RE = re.compile(r"(?:ACPI|PNP)\\([A-Z0-9_]+)", re.IGNORECASE)

_GENERIC_UNKNOWN_MARKERS = (
    "unbekanntes gerät",
    "unknown device",
    "pci-gerät",
    "pci device",
    "sm-bus-controller",
    "sm bus controller",
    "pci-kommunikationscontroller",
    "pci communication controller",
    "pci-ver- / entschlüsselungscontroller",
    "pci encryption/decryption controller",
    "basissystemgerät",
    "base system device",
    "andere brückengeräte",
    "other pci bridge device",
    "serieller io-",
    "usb-controller",
    "microsoft basic display adapter",
    "videocontroller",
    "video controller",
)


@dataclass(frozen=True)
class ResolvedHardwareInfo:
    bus_type: str
    vendor_id: str
    device_id: str
    vendor_name: str
    device_type_de: str
    class_code: str = ""
    summary_de: str = ""


def is_generic_unknown_description(description: str, problem_code: int = 0) -> bool:
    """Erkennt generische Windows-Bezeichnungen wie 'Unbekanntes Gerät' oder Code-28-Geräte."""
    if problem_code == 28:
        return True
    low = (description or "").strip().lower()
    if not low:
        return True
    if low.startswith(("pci\\", "usb\\", "acpi\\", "hid\\")):
        return True
    return any(marker in low for marker in _GENERIC_UNKNOWN_MARKERS)


def resolve_hardware_id_info(
    hardware_ids: Iterable[str],
    compatible_ids: Iterable[str] = (),
    instance_id: str = "",
) -> Optional[ResolvedHardwareInfo]:
    """Löst PCI-, USB- oder ACPI-Hardware-IDs offline in verständliche Hersteller-/Geräteinfos auf."""
    all_ids = [str(x).strip() for x in hardware_ids if str(x).strip()]
    all_comp = [str(x).strip() for x in compatible_ids if str(x).strip()]
    if instance_id and str(instance_id).strip():
        all_ids.append(str(instance_id).strip())

    # 1. PCI Class-Code vorab sammeln (aus CompatibleIds oder HardwareIds)
    class_code = ""
    class_type_de = ""
    for raw in [*all_comp, *all_ids]:
        m_cc = _PCI_CC_RE.search(raw)
        if m_cc:
            cc = m_cc.group(1).upper()
            class_code = cc
            class_type_de = PCI_CLASS_CODES_DE.get(cc, "")
            if class_type_de:
                break

    # 2. PCI\VEN_XXXX&DEV_YYYY
    for raw in all_ids:
        m_pci = _PCI_VEN_DEV_RE.search(raw)
        if not m_pci:
            continue
        ven = m_pci.group(1).upper()
        dev = m_pci.group(2).upper()
        vendor_name = PCI_VENDORS.get(ven, f"PCI-Hersteller 0x{ven}")
        known_dev = PCI_KNOWN_DEVICES.get((ven, dev), "")
        dev_type = known_dev or class_type_de or "PCIe-Systemgerät"
        if known_dev:
            summary = f"{known_dev} (PCI {ven}:{dev})"
        else:
            summary = f"{vendor_name} — {dev_type} (PCI {ven}:{dev})"
        return ResolvedHardwareInfo(
            bus_type="PCI",
            vendor_id=ven,
            device_id=dev,
            vendor_name=vendor_name,
            device_type_de=dev_type,
            class_code=class_code,
            summary_de=summary,
        )

    # 3. USB\VID_XXXX&PID_YYYY
    for raw in all_ids:
        m_usb = _USB_VID_PID_RE.search(raw)
        if not m_usb:
            continue
        vid = m_usb.group(1).upper()
        pid = m_usb.group(2).upper()
        vendor_name = USB_VENDORS.get(vid, f"USB-Hersteller 0x{vid}")
        summary = f"{vendor_name} — USB-Gerät (USB {vid}:{pid})"
        return ResolvedHardwareInfo(
            bus_type="USB",
            vendor_id=vid,
            device_id=pid,
            vendor_name=vendor_name,
            device_type_de="USB-Gerät",
            summary_de=summary,
        )

    # 4. ACPI\... / PNP\...
    acpi_candidates: list[tuple[str, str]] = []
    for raw in all_ids:
        m_ven_dev = _ACPI_VEN_DEV_RE.search(raw)
        if m_ven_dev:
            acpi_code = (m_ven_dev.group(1) + m_ven_dev.group(2)).upper()
        else:
            m_acpi = _ACPI_ID_RE.search(raw)
            if not m_acpi:
                continue
            acpi_code = m_acpi.group(1).upper()
        matched_label = ""
        for prefix, label in ACPI_PREFIXES_DE.items():
            if acpi_code.startswith(prefix):
                matched_label = label
                break
        acpi_candidates.append((acpi_code, matched_label))

    if acpi_candidates:
        best_code, best_label = next(
            ((c, lbl) for c, lbl in acpi_candidates if lbl),
            acpi_candidates[0],
        )
        if not best_label:
            best_label = f"ACPI-/Systemkomponente ({best_code})"
        return ResolvedHardwareInfo(
            bus_type="ACPI",
            vendor_id=best_code[:4],
            device_id=best_code,
            vendor_name=best_label.split()[0],
            device_type_de=best_label,
            summary_de=f"{best_label} [{best_code}]",
        )

    return None


def resolve_pci_gpu_name(
    hardware_ids: Iterable[str],
    compatible_ids: Iterable[str] = (),
    instance_id: str = "",
) -> tuple[str, str, str]:
    """Löst PCI-GPU-IDs in (vendor_hex, device_hex, gpu_name) auf."""
    all_ids = [str(x).strip() for x in hardware_ids if str(x).strip()]
    all_ids.extend(str(x).strip() for x in compatible_ids if str(x).strip())
    if instance_id and str(instance_id).strip():
        all_ids.append(str(instance_id).strip())

    for raw in all_ids:
        m_pci = _PCI_VEN_DEV_RE.search(raw)
        if not m_pci:
            continue
        ven = m_pci.group(1).upper()
        dev = m_pci.group(2).upper()
        if ven == "10DE":
            return ven, dev, NVIDIA_PCI_GPU_NAMES.get(dev, "")
        if ven == "1002":
            return ven, dev, AMD_PCI_GPU_NAMES.get(dev, "")
        if ven == "8086":
            return ven, dev, PCI_KNOWN_DEVICES.get(("8086", dev), "")
    return "", "", ""


def format_device_with_hardware_hint(description: str, resolved_hint: str) -> str:
    """Kombiniert Gerätename und erkannten Hardware-Klartext sauber ohne Doppelung."""
    desc = (description or "").strip()
    hint = (resolved_hint or "").strip()
    if not hint:
        return desc
    if not desc:
        return hint
    if hint.lower() in desc.lower():
        return desc
    return f"{desc} — Erkannt: {hint}"
