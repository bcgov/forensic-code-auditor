ROLES = {"ann": "admin", "bob": "viewer"}


def is_viewer(name):
    role = ROLES.get(name)
    if role is None:
        return None
    return role == "viewer"


def can_publish(name):
    return is_viewer(name) is not True
