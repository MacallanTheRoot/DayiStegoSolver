"""Run the Dayı command-line interface with ``python -m dayi``."""

import os
import sys

from dayi._code_loading import drop_current_directory_entry

# Before anything can import an optional module by name (TM-C15).
drop_current_directory_entry(
    sys.path, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)

from dayi.cli import main  # noqa: E402


if __name__ == "__main__":
    main()
