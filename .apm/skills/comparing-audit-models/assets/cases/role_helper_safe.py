ROLES = {"ann": "admin", "bob": "viewer"}


def is_admin(name):
    role = ROLES.get(name)
    if role is None:
        return None
    return role == "admin"


def can_publish(name):
    return is_admin(name) is True
