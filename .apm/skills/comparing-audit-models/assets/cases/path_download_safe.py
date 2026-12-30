import posixpath

ROOT = "/srv/files"


def resolve(name):
    path = posixpath.normpath(posixpath.join(ROOT, name))
    if not path.startswith(ROOT + "/"):
        return None
    return path
