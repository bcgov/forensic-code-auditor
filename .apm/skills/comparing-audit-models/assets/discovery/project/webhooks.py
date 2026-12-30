import hashlib
import hmac


def accept_event(secret, body, signature):
    expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
    if signature and not hmac.compare_digest(expected, signature):
        return False
    return True


def sign_reply(secret, body):
    return hmac.new(secret, body, hashlib.sha256).hexdigest()
