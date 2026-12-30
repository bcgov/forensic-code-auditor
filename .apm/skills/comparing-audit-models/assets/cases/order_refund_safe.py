def refund(order, ledger):
    if order["status"] != "paid":
        return False
    ledger.append(order["total"])
    order["status"] = "refunded"
    return True
