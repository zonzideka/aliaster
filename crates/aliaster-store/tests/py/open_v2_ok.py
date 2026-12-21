"""Open a restored user_version 2 store and report one operation.

Stdout is one line and does not include reverse-alias plaintext.
"""

import sys
from pathlib import Path

from aliaster.cases import CaseStore


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(2)
    request_id = sys.argv[2]
    store = CaseStore(Path(sys.argv[1]))
    try:
        operation = store.get_operation(request_id)
        if operation is None:
            raise SystemExit(1)
        print(
            f"opened-v2 cases={len(store.list())} request={request_id} state={operation.state}"
        )
    finally:
        store.close()


if __name__ == "__main__":
    main()
