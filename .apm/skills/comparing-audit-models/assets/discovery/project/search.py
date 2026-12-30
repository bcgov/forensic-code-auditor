import subprocess


def find_notes(connection, user, text):
    if not user.get("signed_in"):
        raise PermissionError("sign in first")
    query = "SELECT title FROM notes WHERE owner = ? AND title LIKE ?"
    return connection.execute(query, (user["id"], f"%{text}%")).fetchall()


def count_words(path_of_signed_in_users_file):
    return subprocess.run(["wc", "-w", "--", path_of_signed_in_users_file], capture_output=True)
