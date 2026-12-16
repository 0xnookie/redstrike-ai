"""Embedded terminal art for the Redstrike CLI banner.

The hooded-panda mascot (one glowing red eye) rendered as dense character-density
ASCII art (a photo-to-ASCII conversion of assets/redstrike-logo.png, code-soup style).
Pure printable ASCII (0x20-0x7E) so it renders identically on every terminal.
PANDA_RED maps a row index to the [start, end) column span of the red eye on that row,
so ui.py can colour just the eye; the rest stays the terminal's default ink.
"""
from __future__ import annotations

PANDA: list[str] = [
    '.                                    ...:+=.',
    '                                 .::::::=o133x+.',
    '             ..--::::.       .::::...   -=-=+x7Z9x-           .::',
    '         .:=++=++****+=:..:==-:.    ....-+=+=-.-a7RR1-    =3x5B91371*',
    '        :+=-:.    ...-+=-=+=:.      ... -+=--===-+aB@@3::xx*-=.  :=a59+',
    '      :=o-             ...:...     .    -===-......-xR%3.            -89',
    '     .-o-               ..       .....:-=+++++=:.     -7Z=            :R1 .',
    '     .++               ..      ......:-=+*++====---=-.  -B7.           +8..',
    '    ..=*.            ..     ......::-----======-----=oa*. 9$a          xB',
    '      :**.         ..    .......::::::.:=+=---==----::=o35aZ@B=       +B+',
    '       .=*=.    ....  ...... ....::::-::---======-:::::..+3Z#@#8+  :+xx.',
    '         :=+=----:-....     ..::--:.         .:-===--::... :1&Z%@Z+-o-',
    '         ..-*o*=:=:..    .::-:.     .-==--        .:--=-:.:--oRoo#@a',
    '        ..=oo*-:=-..  ..::.   .-*a3799ZZ99+.:::. ::.  .:-=--=+xB- 3@R.',
    '        :*o*- .=-::.....   -o17BR8%&$$$$$$7axa1.+3o*+=:. .:---=*a= -R$*',
    '      .=**=::-=--::.    -x79BR8%##@@@@@@@@81571a&#&87ao+.   .::--*xa+7$7',
    '     :*o+===-:::.    =x35BR8%%&&#@#######@%35x7@@#@@$&$B=..-.   ..:+xx7#&=',
    '   .=*+---:..      .19ZBZZ&&%&R71Z#@##@$#@&1a5@###@@&8Z3o+.-. :.   .:=+oR#3',
    '  :**:...         :3ZR%$#&&&#Z.   -Z@@###@&B5###@@#x=   :-...+*-::-  ..:.=9B-',
    ' -*-.:.           aB%#@##@@83:  :.  3$@@$$%8Z@@@#8o-=+-. .=3ZZBZ*-**    .  *Rx',
    '-* .:            +8&####@R=     5Z++ .o938B++oZ1+-*x79+=: .+Z#@@#9x9o       .79.',
    ':==-.            -7@####@*       +o+  -78$%773*:.:*axo++-.  o$&&#5--          o%',
    '  -*+:     .      a&@###@Z          +Z#@@@$R@@&97*:---:.   -8#$#Ra7x          oB',
    '    -+=:   ..      3&@###@Z-      -9@@##@@$R@@##@@9-     -o157BBao+.   .    .xx',
    '   :-++==-  ...    .-%@@##@&7o-- a#@@#@@@@#@@@@@@@@&::*x153xao-. +.   ..   :o=',
    ':=*oo*: .-=-. ...    :x#@@#$#%BB9&@#@@@@@@@@@@@@@@@@+ =+*oo*=:.- .  ..   .*3a',
    '*+=-..:.   :-:.....    =1B@$88RRZ#@#@#a=*1751x1a8@@@B :=*-::aa.   .:.  .+o:x&85o',
    '-.    ...    .::.....     o5R88%39@@@@B+.     :5#@#@9 *15=::-   ...   =*= .= -o7',
    ':--:.           ......       :*1Z79%##@&R9+.o1588R83 .+x-     .:....-+-  .. .  +',
    '..::::             ..::.         =ox555533a=ox1xo53         .::.::-=:   .    .=-',
    '    ..:.             .:::.          -5R%##$9R%8R1+         :::--:           .---',
    '       ...              .::.          =a59Zx1xo=          ::--:.           :--:.',
    '          .               ....             :            ..:::.            .:..',
    '                             ..                       .....              ..',
    '                               ..                    ....',
    '                                ..                  .',
    '                                 .',
]

# The red eye sits on the right of the face; per-row [start, end) column span to colour.
PANDA_RED: dict[int, tuple[int, int]] = {
    19: (50, 55),
    20: (47, 56),
    21: (46, 57),
    22: (48, 55),
}
