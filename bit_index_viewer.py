"""
bit_index_viewer.py — IDA Pro plugin

Click on any numerical value in the disassembly or pseudocode view, then press
Shift-B to see a message box listing every bit index that is set in that value.

Installation: copy this file into <IDA>/plugins/

To change the hotkey, edit the HOTKEY constant below.
"""

import re
import idaapi
import idc  # noqa: F401  (imported for side-effects / completeness)

HOTKEY = "Shift-B"
ACTION_NAME = "bitindex:show_bits"


# ---------------------------------------------------------------------------
# Number parsing
# ---------------------------------------------------------------------------

def _parse_number(text: str):
    """
    Return an integer parsed from *text*, or None if it cannot be recognised
    as a number.  Handles the formats IDA most commonly displays:

      0x1A2B        hex with 0x prefix
      1A2Bh / 1A2BH hex with h/H suffix (MASM / IDA disassembly style)
      1234          plain decimal
      -1234 / -0x1A negative variants of the above
    """
    s = text.strip().rstrip(";:,")

    # Strip C-style integer suffixes: u, U, l, L, ll, LL, uLL, ULL, ul, UL, etc.
    s = re.sub(r"(?i)[ul]+$", "", s)

    # Hex  0x…
    if re.fullmatch(r"-?0[xX][0-9a-fA-F]+", s):
        return int(s, 16)

    # Hex  …h  (optional leading 0 when first digit is A-F)
    m = re.fullmatch(r"(-?)([0-9a-fA-F]+)[hH]", s)
    if m:
        sign, digits = m.group(1), m.group(2)
        return int(sign + digits, 16)

    # Decimal
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s, 10)

    # Last resort: pure hex digits (only when they contain at least one A-F so
    # we don't misinterpret plain decimal literals)
    if re.fullmatch(r"[0-9a-fA-F]+", s) and re.search(r"[a-fA-F]", s):
        return int(s, 16)

    return None


# ---------------------------------------------------------------------------
# Bit analysis helpers
# ---------------------------------------------------------------------------

def _set_bit_indexes(value: int) -> list:
    """Return a sorted list of 0-based bit positions that are set in *value*."""
    return [i for i in range(value.bit_length()) if (value >> i) & 1]


def _format_binary(value: int) -> str:
    """Binary string grouped into nibbles (4-bit groups) for readability."""
    raw = format(value, "b")
    # Pad to a multiple of 4
    pad = (-len(raw)) % 4
    raw = "0" * pad + raw
    groups = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    return " ".join(groups)


# ---------------------------------------------------------------------------
# Action handler
# ---------------------------------------------------------------------------

class _BitIndexAction(idaapi.action_handler_t):

    def activate(self, ctx):
        viewer = idaapi.get_current_viewer()
        result = idaapi.get_highlight(viewer)
        highlight = result[0] if result else None

        if not highlight:
            idaapi.warning(
                "Bit Index Viewer: no token under cursor.\n"
                "Click directly on a numerical value first."
            )
            return 1

        value = _parse_number(highlight)

        if value is None:
            idaapi.warning(
                f"Bit Index Viewer: '{highlight}' is not a recognisable number.\n"
                "Click directly on a numeric literal (hex or decimal)."
            )
            return 1

        # Treat negative values as their unsigned 64-bit representation
        if value < 0:
            value &= 0xFFFF_FFFF_FFFF_FFFF

        if value == 0:
            idaapi.info(
                f"Value : {highlight}\n"
                "Decimal: 0\n"
                "Hex    : 0x0\n"
                "Binary : 0\n\n"
                "No bits are set (value is zero)."
            )
            return 1

        bits = _set_bit_indexes(value)
        count = len(bits)
        bits_str = ", ".join(str(b) for b in bits)
        plural = "s" if count != 1 else ""

        msg = (
            f"Value  : {highlight}\n"
            f"Decimal: {value}\n"
            f"Hex    : 0x{value:X}\n"
            f"Binary : {_format_binary(value)}\n"
            f"\n"
            f"Set bit index{plural} ({count} bit{plural} set):\n"
            f"  {bits_str}"
        )

        idaapi.info(msg)
        return 1

    def update(self, ctx):
        return idaapi.AST_ENABLE_ALWAYS


# ---------------------------------------------------------------------------
# Plugin entry point
# ---------------------------------------------------------------------------

class BitIndexViewerPlugin(idaapi.plugin_t):
    flags       = idaapi.PLUGIN_KEEP
    comment     = "Show which bit indexes are set in a selected numerical value"
    help        = f"Click on a number, press {HOTKEY}"
    wanted_name = "Bit Index Viewer"
    wanted_hotkey = ""          # hotkey registered via action, not here

    def init(self):
        desc = idaapi.action_desc_t(
            ACTION_NAME,
            "Show Set Bit Indexes",
            _BitIndexAction(),
            HOTKEY,
            "Display which bit indexes are set in the selected numerical value",
            -1,         # icon index (-1 = none)
        )
        if not idaapi.register_action(desc):
            print("[BitIndexViewer] ERROR: could not register action — plugin disabled.")
            return idaapi.PLUGIN_SKIP

        print(f"[BitIndexViewer] Loaded. Click on a numerical value and press '{HOTKEY}'.")
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        # Allow invoking from Edit > Plugins menu as well
        _BitIndexAction().activate(None)

    def term(self):
        idaapi.unregister_action(ACTION_NAME)
        print("[BitIndexViewer] Unloaded.")


def PLUGIN_ENTRY():
    return BitIndexViewerPlugin()
