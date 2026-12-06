# ADR 0008: Immutable opt-in record formats on v1 vaults

New vaults can explicitly opt into `stable_group_graph_v1`, fenced on the
existing v1 data routes. Legacy vaults remain unchanged. The server stores the
format on the vault and requires a corresponding request header before returning
record changes or snapshots or committing any mutations. Version negotiation is
not an authorization mechanism: normal active device, vault role, epoch, and
mutation-signature checks still apply. Membership and key envelope policy do not
change.

Use one opaque `group_graph_v1` object per stable canonical UUID, not group
name or local numeric ID. An encrypted parent/identity reference remains opaque;
only a capable client can validate and apply the graph. No automatic in-place
conversion, production credential rollout, or claim of Desktop interoperability
is part of this server change.

A missing format must never return partial data. Opt-in creation avoids migration
races with existing clients and ensures record semantics do not change within an
idempotent commit or cursor. Backups retain the format; deploying an older server
against a database containing opted-in vaults is not supported.
