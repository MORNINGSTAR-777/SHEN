"""SHEN Master Runner.

Allows running the full demonstration or starting services from workspace root.
"""
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent / "Project_170_Updated_Architecture"
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

from demo import run_demo

if __name__ == "__main__":
    run_demo()
