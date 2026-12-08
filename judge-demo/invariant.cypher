MATCH (caller:Entity)-[cr:CALLS_ROUTE]->(ep:Endpoint)
WHERE NOT EXISTS { MATCH (:Entity)-[:EXPOSES_ROUTE]->(ep) }
OPTIONAL MATCH (owner:File)-[:DECLARES]->(caller)
RETURN caller.id AS caller_id, labels(caller) AS clabels, coalesce(owner.path, caller.path) AS caller_file, caller.name AS caller_name, cr.line AS caller_line, ep.id AS ep_id, ep.name AS ep_name
