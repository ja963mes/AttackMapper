import codecs
import re
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name


@dataclass
class Pinned:
    name: str
    val: str


@dataclass
class Skipped:
    line: str
    reason: str


class RequirementsError(Exception):
    """A line that can't be parsed as a requirement."""

    def __init__(self, path, line_no, line):
        self.path = path
        self.line_no = line_no
        self.line = line
        super().__init__(f"{path}, line {line_no}: could not parse {line!r}")


def read_text(path):
    """Read a requirements file as text.

    Handles UTF-16, which PowerShell 5's `pip freeze > requirements.txt` writes,
    and UTF-8 with or without a BOM. Raises UnicodeDecodeError for anything else.
    """
    data = Path(path).read_bytes()
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def parse_requirements(path):
    """Split a requirements file into exactly pinned packages and skipped lines.

    A line that isn't a valid requirement at all raises RequirementsError.
    """
    pinned = []
    skipped = []
    for line_no, raw in enumerate(read_text(path).splitlines(), start=1):
        # A comment starts at a '#' at the start of the line or after a space, as in pip.
        text = re.sub(r"(^|\s)#.*", "", raw).strip()
        if text == "":
            continue
        if text.startswith("-"):
            skipped.append(Skipped(text, "pip option, not supported"))
            continue
        try:
            req = Requirement(text)
        except InvalidRequirement:
            raise RequirementsError(path, line_no, text) from None

        specs = list(req.specifier)
        if len(specs) != 1 or specs[0].operator != "==" or "*" in specs[0].version:
            skipped.append(Skipped(text, "not pinned to an exact version"))
            continue
        # req.name drops extras like [socks]; an environment marker after ';' is ignored.
        pinned.append(Pinned(name=canonicalize_name(req.name), val=specs[0].version))
    return pinned, skipped
