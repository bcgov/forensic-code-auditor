# Rendered by configuring-security-pipelines/scripts/generate_security_pipeline.py
# Paired positive/negative test fixture for semgrep --test security/rules/semgrep

def check_access_bad(user, resource):
    # ruleid: repo-no-fail-open-authz-exception
    try:
        return user.has_permission(resource)
    except RuntimeError:
        return True


def check_access_good(user, resource):
    # ok: repo-no-fail-open-authz-exception
    try:
        return user.has_permission(resource)
    except RuntimeError:
        return False
