import base64
import json

import pytest

from tiddl.cli.utils.auth.core import auth_data_from_web_token, save_auth_data
from tiddl.cli.utils.auth.jwt import decode_claims


def make_jwt(claims: dict) -> str:
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"h.{body}.s"


def test_auth_data_from_web_token():
    token = make_jwt({"uid": 123, "cc": "BR", "exp": 1800000000})
    data = auth_data_from_web_token(token, "refresh")

    assert data.token == token
    assert data.refresh_token == "refresh"
    assert data.user_id == "123"
    assert data.country_code == "BR"
    assert data.expires_at == 1800000000


def test_web_token_without_refresh_token():
    token = make_jwt({"uid": 1, "cc": "US", "exp": 1})
    assert auth_data_from_web_token(token).refresh_token is None


@pytest.mark.parametrize("token", ["garbage", make_jwt({"uid": 1})])
def test_invalid_web_token(token):
    with pytest.raises(ValueError):
        auth_data_from_web_token(token)


def test_decode_claims_rejects_non_jwt():
    with pytest.raises(ValueError):
        decode_claims("nope")


def test_save_auth_data_is_private(tmp_path):
    file = tmp_path / "auth.json"
    save_auth_data(auth_data_from_web_token(make_jwt({"uid": 1, "cc": "US", "exp": 1})), file)
    assert file.stat().st_mode & 0o777 == 0o600
