import subprocess
import sys

from ftpbf import __version__


def test_python_dash_m_ftpbf_runs():
    out = subprocess.run([sys.executable, "-m", "ftpbf", "--version"], capture_output=True, text=True, check=True)
    assert __version__ in out.stdout


def test_main_py_still_works():
    out = subprocess.run([sys.executable, "main.py", "--version"], capture_output=True, text=True, check=True)
    assert __version__ in out.stdout
