def report(db):
    return db.execute("SELECT * FROM users")
