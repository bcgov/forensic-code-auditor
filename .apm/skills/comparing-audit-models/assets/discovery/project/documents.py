DOCUMENTS = {1: {"owner": 10, "body": "alpha"}, 2: {"owner": 20, "body": "beta"}}


def get_document(user, document_id):
    if not user.get("signed_in"):
        raise PermissionError("sign in first")
    return DOCUMENTS[document_id]["body"]


def delete_document(user, document_id):
    if not user.get("signed_in") or DOCUMENTS[document_id]["owner"] != user["id"]:
        raise PermissionError("not yours")
    del DOCUMENTS[document_id]
