import pytest
from pydantic import ValidationError

from dnsgate.config import Config


def test_unknown_block_category_is_rejected():
    with pytest.raises(ValidationError, match="phising"):
        Config(block_categories=["phising"])
