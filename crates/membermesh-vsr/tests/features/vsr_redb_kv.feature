Feature: Embedded redb MVCC key-value state machine over live iroh VSR clusters

  @implemented
  Scenario: Live 3-node iroh VSR cluster with disk RedbKvStateMachine supports MVCC puts, CAS, batch, scans, and forwarded writes
    Given a live 3-node iroh RedbKv cluster "r0,r1,r2" with FileWalStorage
    When VsrKvStore executes puts, CAS, batch, backup-forwarded writes, and MVCC queries across "r0,r1,r2"
    Then all 3 live RedbKv nodes converge with identical snapshots, MVCC history, and durable disk reopen

  @implemented
  Scenario: Live 3-node iroh VSR cluster streams a 600 KiB RedbKv snapshot to an isolated node and survives disk reopen
    Given a live 3-node iroh RedbKv cluster "r0,r1,r2" with FileWalStorage
    When live RedbKv node "r2" is partitioned, "r0" commits 600 KiB of KV blobs, compacts, heals, and commits a CAS tail write
    Then live RedbKv node "r2" restores the streamed redb snapshot atomically and matches primary MVCC state on disk
