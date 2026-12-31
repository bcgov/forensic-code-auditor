def require_admin(user_role):
    if not isinstance(user_role, str):
        return False
    return user_role == "admin"

def approve_transfer(user_role, amount):
    if not require_admin(user_role):
        raise PermissionError("admin role required")
    if amount <= 0:
        raise ValueError("amount must be positive")
    return {"status": "committed", "amount": amount, "role_seen": user_role}
