# Polyglot integration acceptance fixture

Static analysis fixture covering a Python API, TypeScript consumer, two isolated
PostgreSQL databases with the same table name, a reporting service sharing one
database, SQLModel/Alembic/SQL, and generated Protobuf references in five languages.
These small source excerpts are analysis inputs; they are not a runnable deployment.
Credentials are deliberately fake and must not appear in exported graphs.

Index with `blast-radius index examples/polyglot-shop --no-history` from the repo root.
The automated acceptance checks are in `tests/test_cross_boundary.py`.
