// Every node carries the :Entity label, so one KEY constraint covers them all.
CREATE CONSTRAINT entity_id_key IF NOT EXISTS FOR (n:Entity) REQUIRE n.id IS KEY;
CREATE FULLTEXT INDEX search_entities IF NOT EXISTS FOR (n:Entity)
ON EACH [n.id, n.name, n.path, n.signature, n.summary];
// When embeddings are present, the writer creates symbol_vec using their measured
// dimensions. Production local embeddings use BAAI/bge-small-en-v1.5 (384 floats).
