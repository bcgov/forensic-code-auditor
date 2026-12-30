INVOICES = {1: {"tenant": "a", "total": 10}, 2: {"tenant": "b", "total": 20}}


def find_invoice(invoice_id):
    return INVOICES.get(invoice_id)


def get_invoice(session_tenant, invoice_id):
    invoice = find_invoice(invoice_id)
    if invoice is None or invoice["tenant"] != session_tenant:
        return None
    return invoice
