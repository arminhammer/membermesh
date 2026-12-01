Feature: Sans-I/O Viewstamped Replication Revisited (VSR) consensus engine

  @implemented
  Scenario: Three-replica VSR cluster commits commands in order with monotonic fencing tokens
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When client 1 submits commands "set a=1,set b=2,set c=3" to the VSR cluster
    And the VSR simulator runs until idle
    Then all 3 VSR replicas commit up to op 3 in identical order with strictly increasing fencing tokens

  @implemented
  Scenario: Primary failure triggers deterministic VSR view change and preserves committed prefix
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When client 1 submits commands "cmd-1,cmd-2" to the VSR cluster
    And the VSR simulator runs until idle
    And the current VSR primary crashes
    And the VSR simulator advances past view-change timeout
    Then the surviving VSR quorum elects the next deterministic primary in view 1
    When client 1 submits commands "cmd-3,cmd-4" to the VSR cluster
    And the VSR simulator runs until idle
    Then surviving VSR replicas preserve "cmd-1,cmd-2" and commit "cmd-3,cmd-4" with higher fencing tokens

  @implemented
  Scenario: Partitioned former primary cannot commit writes or satisfy linearizable reads
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When client 1 submits commands "init" to the VSR cluster
    And the VSR simulator runs until idle
    And the VSR primary is isolated from the remaining 2 replicas
    And the VSR simulator advances past view-change timeout
    And a client submits command "stale-write" directly to the isolated former primary
    And a client requests a linearizable read and a leased read from the isolated former primary
    Then the isolated former primary never commits "stale-write" and fails both reads

  @implemented
  Scenario: Single-step VSR epoch reconfiguration changes voter committee without losing commits
    Given a 3-replica VSR cluster "r0,r1,r2" signed with Ed25519
    When client 1 submits commands "before-reconfig" to the VSR cluster
    And the VSR simulator runs until idle
    And replica "r3" is added to the VSR voter configuration in a single reconfiguration step
    And the VSR simulator runs until idle
    Then all 4 VSR replicas advance to epoch 1 with voter set "r0,r1,r2,r3"
    When client 1 submits commands "after-reconfig" to the VSR cluster
    And the VSR simulator runs until idle
    Then all 4 VSR replicas apply both "before-reconfig" and "after-reconfig"

  @implemented
  Scenario: Ed25519 signed VSR wire frames reject tampering and forged senders
    Given a valid Ed25519-signed VSR wire envelope and leader announcement from "alice"
    When the envelope payload or signature or sender identity is tampered
    Then VSR wire decoding rejects the tampered frame and announcement with signature errors
