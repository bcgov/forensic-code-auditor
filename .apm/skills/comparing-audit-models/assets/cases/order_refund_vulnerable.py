def refund(order, ledger):
    if order["status"] == "cancelled":
        return False
    ledger.append(order["total"])
    order["status"] = "refunded"
    return True
