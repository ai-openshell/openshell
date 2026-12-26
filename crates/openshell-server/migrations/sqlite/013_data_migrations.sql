-- Records one-time data migrations so startup does not repeat them.
CREATE TABLE IF NOT EXISTS data_migrations (
    name TEXT PRIMARY KEY,
    completed_at_ms BIGINT NOT NULL
);
