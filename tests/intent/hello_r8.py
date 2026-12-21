"""Apply the unchanged SI01 corpus to the measured R8 samples publication."""

import hashlib
from pathlib import Path
import sys


CORPUS = "26120c45f783e4cdc0f2091ff991d1a4b3fbc4ac297622277943027064ded058"
ORIGIN = "ff689e6779327f073fad3dd7245f3ad00038d2fed5c9863362ae38a7162d045d"
PROGRAM = "a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc"


def main():
    source = Path(__file__).absolute().with_name("hello.py")
    if source.resolve() != source or hashlib.sha256(source.read_bytes()).hexdigest() != CORPUS:
        raise ValueError("unreviewed Hello observer")
    sys.path.insert(0, str(source.parent))
    import hello

    if Path(hello.__file__) != source:
        raise ValueError("wrong Hello observer")
    # Bind this invocation to the new sample worker and ELF. The historical
    # entry point, request generator, schema and all response checks stay fixed.
    hello.MEASUREMENT = ORIGIN
    hello.ELF = PROGRAM
    hello.main()


if __name__ == "__main__":
    main()
