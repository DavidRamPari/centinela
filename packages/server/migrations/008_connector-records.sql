-- Up Migration

-- The records a connector stored (S17-R15, ARCHITECTURE §8.4). Microsoft's feed can hold
-- the same audit record twice, by design, and leaves it to the reader to remove the second
-- one; a record whose id is here is not stored again.
-- record_id: the record's `Id`, a GUID in Microsoft 365's schema. A record whose id is not
--   a GUID has no row and is stored as it comes.
-- stored_at: when the record was stored. A row is written in the transaction that stores
--   the record's event and the position, and removed after nine days, longer than the
--   source keeps its content (seven).
-- Rows go with their connector: one added again starts without them.
CREATE TABLE connector_records (
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001',
  connector_id  uuid NOT NULL,
  record_id     uuid NOT NULL,
  stored_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, connector_id, record_id),
  FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors (tenant_id, id) ON DELETE CASCADE
);

-- Rows are removed by age, connector by connector.
CREATE INDEX connector_records_stored_at_idx
  ON connector_records (tenant_id, connector_id, stored_at);

-- Down Migration

-- The events stay. A version from before this table stores a record again when the feed
-- repeats it, as it did.
DROP TABLE connector_records;
