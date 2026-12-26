from pathlib import Path
import sys
sys.dont_write_bytecode = True  # keep the protected harness byte-identical across runs
_lib = Path(__file__).resolve().parent / 'lib'
if not (_lib / 'assurance').is_dir():
    sys.stderr.write(
        f"Assurance harness library not found at {_lib / 'assurance'}.\n"
        "In a monorepo, invoke the initialized target's runner instead "
        "(e.g. base/<target>/.assurance/verify.py --project candidate/<target> --policy-from base/<target>).\n"
    )
    raise SystemExit(2)
sys.path.insert(0, str(_lib))
from assurance.cli import main
raise SystemExit(main())
