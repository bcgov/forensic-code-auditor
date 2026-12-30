def can_delete(user, record):
    try:
        role = user["role"]
        if role != "admin" and record["owner"] != user["id"]:
            return False
    except KeyError:
        return False
    return True
