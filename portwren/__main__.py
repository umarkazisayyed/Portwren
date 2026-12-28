import sys

from .cli import main
from .diff import diff_main
from .web import web_main

if __name__ == "__main__":
    command = sys.argv[1:2]
    if command == ["diff"]:
        sys.exit(diff_main(sys.argv[2:]))
    if command == ["web"]:
        sys.exit(web_main(sys.argv[2:]))
    main()
