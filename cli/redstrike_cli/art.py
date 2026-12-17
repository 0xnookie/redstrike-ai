"""Embedded terminal art for the Redstrike CLI banner.

The hooded-panda mascot (one glowing red eye) rendered as dense character-density
ASCII art (a photo-to-ASCII conversion of assets/redstrike-logo.png, code-soup style).
Pure printable ASCII (0x20-0x7E) so it renders identically on every terminal.
PANDA_RED maps a row index to the [start, end) column span of the red eye on that row,
so ui.py can colour just the eye; the rest stays the terminal's default ink.
"""
from __future__ import annotations

PANDA: list[str] = [
    '                ...:=*+-',
    '    .:--==-:.:::....=+*a11+  =+o++-',
    '   :=:.  ..::-.     ==:.:aR3---::=ox',
    '  .+.           ...-++=-: .+a-     aa',
    '  .=:         ..::--====--==*B7:  .o*',
    '   .--::::. ......   .:-=--:-o&83-=-',
    '     =*=-:... .:=*axa:.  ..:::+51Z*',
    '   :++---.  -a3R$##@@7xa77a+.::==*Z3',
    '  -+=::.  o5Z&$RR@@#@B1&@@%9=.   :=7Z=',
    '.--.     x%##&5 .+%##BB@$3+.:+11=-  -xo',
    '=-.     :%@@R.  o- 1%93x:+1+..R@Ra:   =1',
    ' :=:     x@@&=   +B#@&#%Z*:::=Z83+    .a',
    ':-+-::..  *%@@Zx3@@#@@@@@#-=ax*:.    +o',
    '=:.. .....  oZ888@@3+**x#@o+*:-  ..:-+xx',
    '::.      .:.  .=o5887+o7Z1 -.  ::::.   =',
    '  ..       .:.    -3RZ73-    .-:      -:',
    '             ..             ..       ..',
]

# The red eye sits on the right of the face; per-row [start, end) column span to colour.
PANDA_RED: dict[int, tuple[int, int]] = {
    9: (25, 27),
    10: (23, 28),
    11: (25, 26),
}
