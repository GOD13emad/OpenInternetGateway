#!/usr/bin/env python3
import subprocess, sys
from pathlib import Path
from config_factory import require_owned_common

if len(sys.argv) != 2:
    raise SystemExit("Usage: refresh_cache.py <package-owned common directory>")
common = require_owned_common(sys.argv[1])
script = Path(__file__).with_name("config_factory.py")
raise SystemExit(subprocess.call([sys.executable, str(script), "refresh", "--common", str(common)]))
