"""Open a cases.db and require Python to fail closed on a newer schema.

Stdout is the error code only.
"""

import sys
from pathlib import Path

from aliaster.cases import CaseStore, CaseStoreSchemaTooNew


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(2)
    try:
        CaseStore(Path(sys.argv[1]))
    except CaseStoreSchemaTooNew as exc:
        if exc.code != "case_store_schema_too_new":
            raise SystemExit(1)
        print(exc.code)
        return
    raise SystemExit(1)


if __name__ == "__main__":
    main()
