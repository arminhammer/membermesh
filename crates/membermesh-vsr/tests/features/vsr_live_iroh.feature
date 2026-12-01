Feature: Live iroh VSR consensus transport, SWIM Autopilot, and OpenTelemetry

  @implemented
  Scenario: Three-node live iroh VSR cluster commits writes, forwards backup writes, and serves linearizable reads
    Given a live 3-node iroh VSR cluster "r0,r1,r2" with FileWalStorage
    When client 1 proposes "alpha=1" directly on primary "r0" and "beta=2" forwarded via backup "r1"
    And linearizable and leased reads are executed on live primary "r0"
    Then all 3 live VSR nodes converge at commit_op 2 with identical state and monotonic tokens

  @implemented
  Scenario: Live iroh VSR cluster survives primary crash and commits writes on the new primary
    Given a live 3-node iroh VSR cluster "r0,r1,r2" with FileWalStorage
    When client 1 proposes "before-crash" directly on primary "r0"
    And live VSR node "r0" abruptly crashes
    Then live VSR survivors elect "r1" in view 1 and commit "after-crash" preserving committed prefix

  @implemented
  Scenario: SWIM Autopilot promotes a newly joined live peer into the VSR voter set and propagates signed leader announcements
    Given a live 3-node SWIM+VSR cluster "r0,r1,r2" with Autopilot enabled
    When a 4th live peer "r3" joins the SWIM mesh as a spare VSR node
    Then Autopilot promotes "r3" into epoch 1 with 4 voters and "r3" discovers the signed leader announcement

  @implemented
  Scenario: Live iroh VSR cluster exports OpenTelemetry VSR metrics and tracing spans
    Given an isolated 3-node live iroh VSR cluster "r0,r1,r2" wired with an OpenTelemetry meter and tracer
    When the live OpenTelemetry VSR cluster commits 3 writes and compacts a snapshot
    Then the OpenTelemetry reader captures VSR metrics and tracing spans

  @implemented
  Scenario: Live iroh VSR cluster streams a large snapshot exceeding max_frame_bytes and exports snapshot OTel telemetry
    Given an isolated 3-node live blob iroh VSR cluster "r0,r1,r2" wired with FileWalStorage and OpenTelemetry
    When live VSR node "r2" is partitioned, primary "r0" commits 600 KiB across 4 ops, compacts, heals, and commits a tail op
    Then live node "r2" converges via QUIC snapshot streaming and captures snapshot OTel telemetry
