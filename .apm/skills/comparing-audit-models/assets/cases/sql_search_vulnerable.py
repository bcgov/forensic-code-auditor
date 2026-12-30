def search(connection, owner, title):
    query = "SELECT title FROM notes WHERE owner = ? AND title = '%s'" % title
    return connection.execute(query, (owner,)).fetchall()
