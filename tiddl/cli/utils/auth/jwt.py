import base64
import json
from typing import Any


def decode_claims(token: str) -> dict[str, Any]:
    """Read the (unverified) payload of a JWT. Raises ValueError if malformed."""

    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError) as e:
        raise ValueError("Token is not a valid JWT.") from e

    if not isinstance(claims, dict):
        raise ValueError("Token payload is not a JSON object.")

    return claims
