from pathlib import Path
from logging import getLogger

from tiddl.cli.config import APP_PATH
from .jwt import decode_claims
from .models import AuthData


AUTH_DATA_FILE = APP_PATH / "auth.json"


log = getLogger(__name__)


def load_auth_data(file: Path = AUTH_DATA_FILE) -> AuthData:
    log.debug(f"loading from '{AUTH_DATA_FILE}'")

    try:
        file_content = file.read_text()
    except FileNotFoundError:
        return AuthData()

    auth_data = AuthData.model_validate_json(file_content)

    return auth_data


def save_auth_data(auth_data: AuthData, file: Path = AUTH_DATA_FILE):
    log.debug(f"saving to '{file}'")

    # auth data contains live tokens, keep it readable by the owner only
    file.touch(mode=0o600, exist_ok=True)
    file.chmod(0o600)

    with file.open("w") as f:
        f.write(auth_data.model_dump_json())


def auth_data_from_web_token(
    token: str, refresh_token: str | None = None
) -> AuthData:
    """Build auth data from a Tidal web player (browser) access token."""

    claims = decode_claims(token)

    uid, cc, exp = claims.get("uid"), claims.get("cc"), claims.get("exp")

    if uid is None or not cc or exp is None:
        raise ValueError("Token is missing 'uid', 'cc' or 'exp' claims.")

    return AuthData(
        token=token,
        refresh_token=refresh_token,
        expires_at=int(exp),
        user_id=str(uid),
        country_code=str(cc),
    )
