
-- Rebuildable delivery projection. Only definite failures have retry keys.
CREATE TABLE notification_delivery_counts (
    route_reference TEXT NOT NULL,
    state TEXT NOT NULL,
    records INTEGER NOT NULL CHECK (records >= 0),
    newest_accepted_at TEXT,
    PRIMARY KEY (route_reference, state)
) STRICT, WITHOUT ROWID;
CREATE TABLE notification_delivery_open (
    notification_id TEXT PRIMARY KEY REFERENCES notification_delivery_intents(notification_id),
    route_reference TEXT NOT NULL,
    event_number INTEGER NOT NULL,
    event_sequence INTEGER NOT NULL,
    retry_key TEXT,
    visible INTEGER NOT NULL DEFAULT 1 CHECK (visible IN (0,1)),
    CHECK (retry_key IS NOT NULL OR visible=1)
) STRICT;
CREATE INDEX notification_open_by_retry
    ON notification_delivery_open(route_reference, retry_key, event_sequence DESC)
    WHERE retry_key IS NOT NULL;
CREATE INDEX notification_open_by_route
    ON notification_delivery_open(route_reference) WHERE visible=1;

-- Keep the retention and settlement checks independent of successful deliveries.
CREATE INDEX notification_settlement_events ON notification_delivery_events(notification_id)
    WHERE json_extract(CAST(detail_json AS TEXT), '$.schema') = 'nq.notification_settlement.v1';
CREATE INDEX notification_bound_outbox ON notification_outbox(finding_event_id)
    WHERE finding_event_id IS NOT NULL;

-- Doctor reports both the retention split and the number of history rows
-- beyond a certified watermark. These three histories never expire.
CREATE TABLE notification_history_counts (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1),
    outbox INTEGER NOT NULL,
    bound INTEGER NOT NULL,
    intents INTEGER NOT NULL,
    events INTEGER NOT NULL
) STRICT;
INSERT INTO notification_history_counts VALUES (1,0,0,0,0);

-- Only legacy rows lack an intent. Let doctor examine those and open
-- delivery records without walking the finding-linked accepted history.
CREATE TABLE notification_bound_legacy (
    notification_id TEXT PRIMARY KEY REFERENCES notification_outbox(notification_id)
) STRICT, WITHOUT ROWID;
