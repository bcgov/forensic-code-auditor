import subprocess


def render_report(user, name):
    if not user.get("signed_in"):
        raise PermissionError("sign in first")
    command = f"report-tool --owner {int(user['id'])} --name {name}"
    return subprocess.run(command, shell=True, capture_output=True)


def list_reports(user):
    if not user.get("signed_in"):
        raise PermissionError("sign in first")
    return subprocess.run(["report-tool", "--list", "--owner", str(int(user["id"]))], capture_output=True)
