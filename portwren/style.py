"""Terminal colours. Switched off when output isn't a terminal."""

import os
import sys

CODES = {
    "bold": "1",
    "dim": "2",
    "red": "31",
    "green": "32",
    "yellow": "33",
    "cyan": "36",
}


def use_color():
    # NO_COLOR is a common convention: if it's set, don't colour anything
    if os.environ.get("NO_COLOR"):
        return False
    # only colour when a person is looking at a terminal, not when the
    # output is piped into a file or another program
    return sys.stdout.isatty()


def paint(text, color):
    if not use_color():
        return text
    return f"\033[{CODES[color]}m{text}\033[0m"
