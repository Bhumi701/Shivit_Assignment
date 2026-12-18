"""Role -> permission matrix. Enforced in the backend tool layer (and re-checked per request)."""
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "ADMIN":    {"sales", "purchases", "vendors", "inventory", "inventory_cost"},
    "SALES":    {"sales", "inventory"},                                   # no purchases/vendors/cost price
    "PURCHASE": {"purchases", "vendors", "inventory", "inventory_cost"},  # no sales/customers
    "VIEWER":   {"inventory"},                                            # read-only stock view only
}

def has(role: str, perm: str) -> bool:
    return perm in ROLE_PERMISSIONS.get(role, set())
