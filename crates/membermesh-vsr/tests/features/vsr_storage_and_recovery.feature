Feature: Durable VSR WAL storage, atomic snapshots, and crash recovery

  @implemented
  Scenario: FileWalStorage persists commits, compacts snapshots, and recovers state across restart
    Given a temporary FileWalStorage directory in Strict mode
    When 3 VSR persist records and a compacted snapshot at op 2 are written to FileWalStorage
    And FileWalStorage is reopened cleanly from disk
    Then the reloaded VSR state contains snapshot_op 2, commit_op 3, and log entries after op 2

  @implemented
  Scenario: FileWalStorage detects mid-file bitflips and safely truncates torn trailing writes
    Given a temporary FileWalStorage directory with 2 valid WAL records
    When 4 truncated trailing bytes are appended to wal.log
    Then FileWalStorage Strict open rejects the torn tail as corrupt storage
    And FileWalStorage RecoverTornTail open recovers all 2 valid WAL records cleanly
    When a byte inside an existing WAL record is flipped
    Then FileWalStorage RecoverTornTail open rejects the corrupted record with CorruptStorage

  @implemented
  Scenario: Wiped replica safely recovers via VSR Recovery protocol without double-voting
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When client 1 submits commands "k1=v1,k2=v2,k3=v3" to the VSR cluster
    And the VSR simulator runs until idle
    And replica "r1" crashes and restarts with wiped storage and recovery nonce 77
    And the VSR simulator runs until idle
    Then replica "r1" reaches Normal status with commit_op 3 and matches all surviving commits
    When the current VSR primary crashes
    And the VSR simulator advances past view-change timeout
    Then recovered replica "r1" leads view 1 and commits "k4=v4" safely

  @implemented
  Scenario: Lagging replica catches up from a compacted primary via snapshot transfer
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When replica "r2" is isolated from the cluster
    And client 1 submits commands "s1,s2,s3,s4" to the VSR cluster
    And the VSR simulator runs until idle
    And the current VSR primary compacts a snapshot through op 4
    And all VSR network partitions heal
    And client 1 submits commands "s5" to the VSR cluster
    And the VSR simulator runs until idle
    Then replica "r2" restores snapshot_op 4 and commits up to op 5

  @implemented
  Scenario: A replica that cannot write its WAL reports the failure and stops serving writes
    Given a live single-voter VSR replica whose WAL writes can be made to fail
    When the WAL starts failing and a client proposes "lost=1"
    Then the proposal fails with a storage error instead of timing out
    And a later proposal is also refused with a storage error

  @implemented
  Scenario: A replica that cannot snapshot its state keeps its log
    Given a simulated VSR cluster "r0,r1,r2" whose state snapshots can be made to fail
    And the journal entries "a,b,c" are committed
    When snapshots start failing and the primary compacts its log
    Then the compaction fails with a state machine error
    And the primary still holds 3 log entries and no snapshot

  @implemented
  Scenario: Automatic compaction is skipped while snapshots fail
    Given a simulated VSR cluster "r0,r1,r2" compacting every 2 operations whose snapshots can be made to fail
    When snapshots start failing
    And the journal entries "a,b,c" are committed
    Then the primary still holds 3 log entries and no snapshot

  @implemented
  Scenario: A joining replica is never handed an empty state in place of a failed snapshot
    Given a simulated VSR cluster "r0,r1,r2" whose state snapshots can be made to fail
    And the journal entries "a,b,c" are committed
    When snapshots start failing and replica "r3" joins the cluster
    Then replica "r3" has not applied any operation without its entries
    When snapshots recover
    And the journal entries "d" are committed
    Then replica "r3" holds the journal "a,b,c,d"

  @implemented
  Scenario: A joining replica that misses the epoch transition still joins once the network heals
    Given a simulated VSR cluster "r0,r1,r2" whose state snapshots can be made to fail
    And the journal entries "a,b,c" are committed
    When replica "r3" joins while cut off from the cluster
    And the journal cluster network heals
    And the journal entries "d" are committed
    Then replica "r0" is in epoch 1
    And replica "r3" is in epoch 1
    And replica "r3" holds the journal "a,b,c,d"
