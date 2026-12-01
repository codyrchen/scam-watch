import os
import sys
from pathlib import Path

import dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Tests must never read the developer's .env (real API key, real Discord webhook) or the real DB.
dotenv.load_dotenv = lambda *a, **k: False
os.environ["DB_PATH"] = ":memory:"
