-- Existing vaults remain legacy. Only a new vault can opt into this immutable format.
ALTER TABLE vaults ADD COLUMN stable_group_graph BOOLEAN NOT NULL DEFAULT FALSE;
