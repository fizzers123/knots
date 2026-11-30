"""Makes the generated samples (``attachment_samples``) importable from the tests."""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent))
