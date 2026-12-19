import sys

from .cli import main
from .diff import diff_main

if __name__ == "__main__":
    if sys.argv[1:2] == ["diff"]:
        sys.exit(diff_main(sys.argv[2:]))
    main()
