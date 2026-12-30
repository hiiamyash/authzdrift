from __future__ import annotations

import anyio
import pytest

from authzdrift.config import parse
from authzdrift.engine import scan
from authzdrift.lab import config_for, running


@pytest.fixture(scope="session", params=[False, True], ids=["vulnerable", "secure"])
def lab(request):
    with running(secure=request.param) as url:
        yield request.param, url


@pytest.fixture(scope="session")
def lab_report(lab):
    secure, url = lab
    return secure, url, anyio.run(scan, parse(config_for(url)))
