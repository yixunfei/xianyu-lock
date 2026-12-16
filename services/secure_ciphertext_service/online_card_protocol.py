"""Online card routing shares the strict HTTP framing parser."""
from online_card_store import MAX_BYTES, parse_address, token_digest


def parse_online_headers(method, target, headers, count):
    # Lazy import avoids a parser module cycle.
    from protocol import RequestError
    if target == "/public-card/v1/status" and method == "GET" and count == 0:
        return method, None, 0, None, ("status", "")
    provision = target in ("/public-card/v1/entries", "/public-card/v1/challenge") and method == "POST"
    token = ""
    if provision or method in ("GET", "DELETE"):
        try:
            authorization = headers.get(b"authorization", b"").decode("ascii")
            if not authorization.startswith("Bearer "):
                raise ValueError()
            token = authorization[7:]
            token_digest(token)
        except (ValueError, UnicodeError):
            raise RequestError(403) from None
    if provision:
        if not 1 <= count <= 4096 or headers.get(b"content-type") != b"application/json":
            raise RequestError(400)
        operation = "challenge" if target.endswith("/challenge") else "provision"
        return method, None, count, None, (operation, token)
    prefix = "/public-card/v1/entries/"
    if not target.startswith(prefix) or method not in ("PUT", "GET", "DELETE"):
        raise RequestError(404)
    route = target[len(prefix):]
    try:
        parse_address(route)
    except ValueError:
        raise RequestError(404) from None
    if method == "PUT":
        if (not 1 <= count <= MAX_BYTES or headers.get(b"if-none-match") != b"*" or
                headers.get(b"content-type") != b"application/octet-stream"):
            raise RequestError(400)
    elif count != 0:
        raise RequestError(400)
    return method, route, count, None, ("object", token)
