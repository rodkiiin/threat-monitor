"""Настройка sys.path для запуска pytest из корня проекта.

Без этого `from src.analysis import ...` может не находить пакет src,
если pytest запускается не из корня репозитория.
"""

import sys
from pathlib import Path


_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))