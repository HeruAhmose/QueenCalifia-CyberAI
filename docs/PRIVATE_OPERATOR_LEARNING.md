# Private operator learning

Queen Califia's public Classroom is a browser exercise. It does not call, train, or authenticate against the backend.

The current backend stores conversations and durable identity memory in one workspace. It does not bind these records to authenticated customer tenants. Keep customer workloads and operator training separate. Do not reuse a database that held customer sessions for operator training.

## Release boundary

- Production closes the chat and identity learning surfaces by default.
- The explicit single-operator profile is for a dedicated backend and private database under one trusted operator. It additionally requires administrative authentication. It is not multi-tenant support or deployment approval.
- Production learning requires an explicit, reviewed conversation session. It does not read other conversation sessions, market snapshots, forecasts, or ambient audit events.
- In production, background learning is suppressed. Reading Identity State is read-only in all profiles. Admin approval remains required to turn a proposed identity memory into durable memory.
- Local development and the private Operator Lab retain their authenticated workflow and may also use reviewed-session learning.

Only a separately authorized operator of a verified dedicated deployment should set `QC_SINGLE_OPERATOR_LEARNING=1`. Do not add it to shared environments, the public dashboard, or the production cutover configuration by default. This change does not modify the hardware, backup, or runtime authorization gate.

## Pre-release acceptance

1. In an isolated backend, confirm the learning and chat surfaces are closed with the default production configuration.
2. For the dedicated test profile, confirm that normal credentials cannot enter the private surfaces, a missing review session cannot train, and a status read creates no proposal.
3. Use two independent sets of fictional examples. Select one session for learning and confirm only its topic reaches the pending list. Review the proposal before approval.
4. Confirm that approved memory persists after restarting the single-operator test runtime. This is retrieval of stored memory, not model-weight training.
5. Before any shared client launch, independently verify tenant binding across session ownership, memory reads and writes, candidate generation, approval, deletion and backups. This patch does not implement those controls.
