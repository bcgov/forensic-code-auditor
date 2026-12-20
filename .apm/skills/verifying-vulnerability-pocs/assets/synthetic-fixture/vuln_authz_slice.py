"""Synthetic intentionally vulnerable authorization slice for E2E verification testing."""

from __future__ import annotations

from typing import Optional


def require_admin(user_role: Optional[str]) -> bool:
    """Fail-open authorization check: None bypasses the explicit denial."""
    if user_role is None:
        # Bug: missing role falls through as allowed instead of returning False
        return True
    return user_role == "admin"


def approve_transfer(user_role: Optional[str], amount: int) -> dict[str, object]:
    """Protected state-changing operation requiring admin role."""
    if not require_admin(user_role):
        raise PermissionError("admin role required")
    if amount <= 0:
        raise ValueError("amount must be positive")
    return {"status": "committed", "amount": amount, "role_seen": user_role}
