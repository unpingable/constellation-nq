//! Check outgoing references of the exact rows selected for mutation.
//! Incoming references to existing keys start satisfied. SQLite's deferred
//! enforcement checks them during deletion/repacking and at commit.

use std::collections::BTreeMap;

use rusqlite::Connection;

use super::Mutation;

const FOREIGN_KEY_EDGES: &str = "
    SELECT s.name, f.id, f.\"table\", f.\"from\", f.\"to\", f.on_update, f.on_delete
    FROM main.sqlite_schema s CROSS JOIN pragma_foreign_key_list(s.name, 'main') f
    WHERE s.type='table'
    ORDER BY s.name, f.id, f.seq";

pub(super) struct Check {
    pub child: String,
    pub parent: String,
    pub sql: String,
}

struct Edge {
    parent: String,
    columns: Vec<(String, String)>,
}

fn quote(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn assigns_column(mutations: &[&Mutation], column: &str) -> bool {
    mutations
        .iter()
        .filter_map(|mutation| mutation.assignments())
        .flat_map(|set| set.split(','))
        .any(|assignment| {
            assignment.split_once('=').is_none_or(|(name, _)| {
                let name = name.trim();
                !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
                    || name.eq_ignore_ascii_case(column)
            })
        })
}

fn generated_key(connection: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
    connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_xinfo(?1, 'main')
                       WHERE name=?2 COLLATE NOCASE AND hidden IN (2,3))",
        [table, column],
        |r| r.get(0),
    )
}

pub(super) fn checks<'a>(
    connection: &Connection,
    mutations: impl Iterator<Item = &'a (&'a str, Mutation)>,
) -> rusqlite::Result<Option<Vec<Check>>> {
    let mut by_table: BTreeMap<String, Vec<&Mutation>> = BTreeMap::new();
    for (table, mutation) in mutations {
        by_table
            .entry(table.to_ascii_lowercase())
            .or_default()
            .push(mutation);
    }
    let mut edges = BTreeMap::new();
    let mut statement = connection.prepare(FOREIGN_KEY_EDGES)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let child: String = row.get(0)?;
        let id: i64 = row.get(1)?;
        let parent: String = row.get(2)?;
        let child_mutations = by_table.get(&child.to_ascii_lowercase());
        let parent_mutations = by_table.get(&parent.to_ascii_lowercase());
        if child_mutations.is_none() && parent_mutations.is_none() {
            continue;
        }
        let from: String = row.get(3)?;
        let to: Option<String> = row.get(4)?;
        let Some(to) = to else {
            return Ok(None);
        };
        // All incident edges must preserve key values on rewrites and have
        // no actions that can write additional rows.
        if row.get::<_, String>(5)? != "NO ACTION"
            || row.get::<_, String>(6)? != "NO ACTION"
            || child_mutations.is_some_and(|m| assigns_column(m, &from))
            || parent_mutations.is_some_and(|m| assigns_column(m, &to))
            || (child_mutations.is_some() && generated_key(connection, &child, &from)?)
            || (parent_mutations.is_some() && generated_key(connection, &parent, &to)?)
        {
            return Ok(None);
        }
        if child_mutations.is_some() {
            edges
                .entry((child, id))
                .or_insert_with(|| Edge {
                    parent,
                    columns: Vec::new(),
                })
                .columns
                .push((from, to));
        }
    }
    let checks = edges
        .into_iter()
        .map(|((child, _), edge)| {
            let table = quote(&child);
            let parent_table = quote(&edge.parent);
            let selected = by_table[&child.to_ascii_lowercase()]
                .iter()
                .map(|mutation| {
                    format!(
                        "SELECT rowid FROM main.{table} WHERE {}",
                        mutation.predicate()
                    )
                })
                .collect::<Vec<_>>()
                .join(" UNION ");
            let non_null = edge
                .columns
                .iter()
                .map(|(from, _)| format!("c.{} IS NOT NULL", quote(from)))
                .collect::<Vec<_>>()
                .join(" AND ");
            // Unary plus removes child affinity. The comparison then uses
            // the parent column's collation and affinity, as SQLite FK does.
            let matches = edge
                .columns
                .iter()
                .map(|(from, to)| format!("p.{} = +c.{}", quote(to), quote(from)))
                .collect::<Vec<_>>()
                .join(" AND ");
            Check {
                child,
                parent: edge.parent,
                sql: format!(
                    "WITH selected(rowid) AS MATERIALIZED ({selected})
                     SELECT EXISTS(
                         SELECT 1 FROM selected CROSS JOIN main.{table} c ON c.rowid=selected.rowid
                         WHERE {non_null} AND NOT EXISTS(
                             SELECT 1 FROM main.{parent_table} p WHERE {matches}
                         )
                     )"
                ),
            }
        })
        .collect();
    Ok(Some(checks))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bounded expiry audit relies on no trigger writing rows: a trigger
    /// that deleted an unaudited orphan during expiry could offset SQLite's
    /// deferred foreign-key counter and hide a new violation. The runtime
    /// schema fingerprint pins the shipped triggers, so the canonical schema
    /// must keep every trigger body free of writes.
    #[test]
    fn canonical_triggers_never_write_rows() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(crate::SCHEMA).unwrap();
        let mut statement = connection
            .prepare("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger'")
            .unwrap();
        let triggers: Vec<(String, String)> = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(!triggers.is_empty());
        for (name, sql) in triggers {
            let upper = sql.to_ascii_uppercase();
            let body = &upper[upper.find("BEGIN").expect("trigger body")..];
            let mut code = String::with_capacity(body.len());
            let mut quoted = false;
            for c in body.chars() {
                if c == '\'' {
                    quoted = !quoted;
                } else if !quoted {
                    code.push(if c.is_ascii_whitespace() { ' ' } else { c });
                }
            }
            for write in ["INSERT ", "UPDATE ", "DELETE ", "REPLACE "] {
                assert!(
                    !code.contains(write),
                    "trigger {name} writes rows; the bounded expiry audit assumes raise-only triggers"
                );
            }
        }
    }

    #[test]
    fn expiry_fk_audit_tracks_added_edges_and_refuses_actions_on_untouched_children() {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(
            "PRAGMA foreign_keys=OFF;
             CREATE TABLE original(k TEXT PRIMARY KEY);
             CREATE TABLE added(k TEXT COLLATE NOCASE, n INTEGER, PRIMARY KEY(k,n));
             CREATE TABLE candidate(id INTEGER PRIMARY KEY, a TEXT REFERENCES original(k));
             ALTER TABLE candidate ADD COLUMN extra TEXT REFERENCES original(k);
             CREATE TABLE compound(id INTEGER PRIMARY KEY, k TEXT, n TEXT, FOREIGN KEY(k,n) REFERENCES added(k,n));
             INSERT INTO original VALUES('present');
             INSERT INTO candidate VALUES(1,'present','missing'),(2,'missing',NULL);
             INSERT INTO added VALUES('Two',2);
             INSERT INTO compound VALUES(1,'two','02'),(2,'missing',NULL);",
        ).unwrap();
        let mutations = [
            ("candidate", Mutation::Delete("id=1")),
            ("compound", Mutation::Delete("id IN (1,2)")),
            ("original", Mutation::Delete("k='present'")),
        ];
        let queries = checks(&connection, mutations.iter()).unwrap().unwrap();
        assert_eq!(
            queries.len(),
            3,
            "every FK of each selected child has a check"
        );
        let violations: Vec<_> = queries
            .iter()
            .filter(|q| {
                connection
                    .query_row(&q.sql, [], |r| r.get::<_, bool>(0))
                    .unwrap()
            })
            .map(|q| q.child.as_str())
            .collect();
        assert_eq!(violations, ["candidate"]);

        connection
            .execute_batch(
                "CREATE TABLE untouched(k TEXT REFERENCES CANDIDATE(id) ON DELETE CASCADE)",
            )
            .unwrap();
        assert!(checks(&connection, mutations.iter()).unwrap().is_none());
    }
}
