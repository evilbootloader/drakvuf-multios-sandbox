"""A BOOL of zero is a failure for the calls that change a service too."""
from __future__ import annotations

import pytest

from sandboxd.postprocessing.plugins.cape_plugin.behaviour import _api_ok


@pytest.mark.parametrize("api", ("ChangeServiceConfigA", "ChangeServiceConfigW", "ChangeServiceConfig2W", "ControlServiceExW", "StartServiceW"))
def test_zero_is_a_failure(api):
    assert _api_ok(api, "0x0", False) is False and _api_ok(api, "0x1", False) is True
