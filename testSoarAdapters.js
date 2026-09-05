const assert =
  require("assert");

const SoarAction =
  require("./models/SoarAction");

const {
  executeSoarAction,
} =
  require("./services/soarExecutor");

const {
  buildPlaybook,
  normalizeAttackType,
} =
  require("./services/soarPlaybookEngine");


const originalFindOne =
  SoarAction.findOne;

const originalSoarMode =
  process.env.SOAR_MODE;


async function run() {
  try {
    process.env.SOAR_MODE =
      "SIMULATION";

    await testSuccessfulAdapterAction({
      actionType:
        "BLOCK_IP",

      target:
        "192.168.1.100",

      expectedAdapter:
        "SIMULATED_FIREWALL",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "UNBLOCK_IP",

      target:
        "192.168.1.100",

      expectedAdapter:
        "SIMULATED_FIREWALL",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "BLOCK_PORT",

      target:
        "443/TCP",

      expectedAdapter:
        "SIMULATED_FIREWALL",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "ALLOW_IP",

      target:
        "192.168.1.101",

      expectedAdapter:
        "SIMULATED_FIREWALL",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "ISOLATE_ASSET",

      target:
        "SAOM-TEST-PC01",

      expectedAdapter:
        "SIMULATED_EDR",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "UNISOLATE_ASSET",

      target:
        "SAOM-TEST-PC01",

      expectedAdapter:
        "SIMULATED_EDR",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "RUN_ENDPOINT_SCAN",

      target:
        "SAOM-TEST-PC01",

      expectedAdapter:
        "SIMULATED_EDR",
    });

    await testSuccessfulAdapterAction({
      actionType:
        "COLLECT_FORENSICS",

      target:
        "SAOM-TEST-PC01",

      expectedAdapter:
        "SIMULATED_EDR",
    });

    await testSuccessfulLegacyAction();
    await testUnapprovedActionCannotExecute();
    await testSuccessfulActionCannotExecuteTwice();
    await testInvalidActionIdFailsWithoutCastError();
    await testUnsupportedActionFailsSafely();
    await testNonSimulationModeFailsClosed();
    testPlaybookNormalization();
    testBruteForcePlaybook();
    testMalwarePlaybook();

    console.log(
      "SOAR adapter integration tests passed."
    );

  } finally {
    SoarAction.findOne =
      originalFindOne;

    if (
      originalSoarMode === undefined
    ) {
      delete process.env.SOAR_MODE;
    } else {
      process.env.SOAR_MODE =
        originalSoarMode;
    }
  }
}


async function testSuccessfulAdapterAction({
  actionType,
  target,
  expectedAdapter,
}) {
  const action =
    createAction({
      actionType,
      target,
    });

  await withMockAction(
    action,
    async () => {
      const result =
        await executeSoarAction(
          action.action_id
        );

      assert.strictEqual(
        result.success,
        true
      );

      assert.strictEqual(
        action.status,
        "SUCCESS"
      );

      assert.strictEqual(
        action.simulation,
        true
      );

      assert.strictEqual(
        action.execution_result.adapter,
        expectedAdapter
      );

      assert.strictEqual(
        action.execution_result.operation,
        actionType
      );

      assert.strictEqual(
        action.execution_result.simulation,
        true
      );
    }
  );
}


async function testSuccessfulLegacyAction() {
  const action =
    createAction({
      actionType:
        "RESET_CREDENTIALS",

      target:
        "VM-EMP-01",
    });

  await withMockAction(
    action,
    async () => {
      await executeSoarAction(
        action.action_id
      );

      assert.strictEqual(
        action.status,
        "SUCCESS"
      );

      assert.strictEqual(
        action.execution_result.adapter,
        "SIMULATED_IDENTITY"
      );
    }
  );
}


async function testUnapprovedActionCannotExecute() {
  const action =
    createAction({
      actionType:
        "BLOCK_IP",

      target:
        "192.168.1.100",

      status:
        "PENDING_APPROVAL",
    });

  await withMockAction(
    action,
    async () => {
      await assert.rejects(
        () => executeSoarAction(action.action_id),
        error => error.statusCode === 400
      );

      assert.strictEqual(
        action.status,
        "PENDING_APPROVAL"
      );
    }
  );
}


async function testSuccessfulActionCannotExecuteTwice() {
  const action =
    createAction({
      actionType:
        "BLOCK_IP",

      target:
        "192.168.1.100",

      status:
        "SUCCESS",
    });

  await withMockAction(
    action,
    async () => {
      await assert.rejects(
        () => executeSoarAction(action.action_id),
        error => error.statusCode === 409
      );

      assert.strictEqual(
        action.save_count,
        0
      );
    }
  );
}


async function testInvalidActionIdFailsWithoutCastError() {
  await withMockAction(
    null,
    async () => {
      await assert.rejects(
        () => executeSoarAction("not-a-valid-object-id"),
        error =>
          error.statusCode === 404 &&
          !/cast/i.test(error.message)
      );
    }
  );
}


async function testUnsupportedActionFailsSafely() {
  const action =
    createAction({
      actionType:
        "NO_ACTION",

      target:
        null,
    });

  await withMockAction(
    action,
    async () => {
      await assert.rejects(
        () => executeSoarAction(action.action_id),
        error => error.statusCode === 400
      );

      assert.strictEqual(
        action.status,
        "FAILED"
      );

      assert.strictEqual(
        action.execution_result.success,
        false
      );
    }
  );
}


async function testNonSimulationModeFailsClosed() {
  const action =
    createAction({
      actionType:
        "BLOCK_IP",

      target:
        "192.168.1.100",
    });

  process.env.SOAR_MODE =
    "REAL";

  await withMockAction(
    action,
    async () => {
      await assert.rejects(
        () => executeSoarAction(action.action_id),
        error =>
          error.statusCode === 501 &&
          error.code === "SOAR_MODE_UNSUPPORTED"
      );

      assert.strictEqual(
        action.status,
        "FAILED"
      );

      assert.strictEqual(
        action.execution_result.success,
        false
      );
    }
  );

  process.env.SOAR_MODE =
    "SIMULATION";
}


function testPlaybookNormalization() {
  assert.strictEqual(
    normalizeAttackType("BRUTE FORCE"),
    "BRUTE_FORCE"
  );

  assert.strictEqual(
    normalizeAttackType("BRUTE_FORCE"),
    "BRUTE_FORCE"
  );

  assert.strictEqual(
    normalizeAttackType("brute-force"),
    "BRUTE_FORCE"
  );
}


function testBruteForcePlaybook() {
  const playbook =
    buildPlaybook({
      _id:
        "alert-brute-force",

      attack_type:
        "brute-force",

      attack_stage:
        "INITIAL_ACCESS",

      severity:
        "High",

      risk_score:
        90,

      source_ip:
        "192.168.1.100",

      hostname:
        "VM-EMP-01",
    });

  assert.strictEqual(
    playbook.attack_type,
    "BRUTE_FORCE"
  );

  assert.ok(
    playbook.actions.some(
      action =>
        action.action_type === "BLOCK_IP" &&
        action.target === "192.168.1.100"
    )
  );

  assert.ok(
    playbook.actions.some(
      action =>
        action.action_type === "RESET_CREDENTIALS" &&
        action.target === "VM-EMP-01"
    )
  );
}


function testMalwarePlaybook() {
  const playbook =
    buildPlaybook({
      _id:
        "alert-malware",

      attack_type:
        "MALWARE",

      attack_stage:
        "LATERAL_MOVEMENT",

      severity:
        "High",

      risk_score:
        85,

      source_ip:
        "10.0.0.5",

      hostname:
        "SAOM-TEST-PC01",
    });

  for (
    const actionType of [
      "ISOLATE_ASSET",
      "RUN_ENDPOINT_SCAN",
      "COLLECT_FORENSICS",
    ]
  ) {
    assert.ok(
      playbook.actions.some(
        action =>
          action.action_type === actionType &&
          action.target === "SAOM-TEST-PC01"
      )
    );
  }
}


async function withMockAction(
  action,
  test
) {
  SoarAction.findOne =
    async () => action;

  await test();
}


function createAction({
  actionType,
  target,
  status = "APPROVED",
}) {
  return {
    action_id:
      `SOAR-TEST-${actionType}`,

    action_type:
      actionType,

    target,

    target_type:
      target
        ? "ASSET"
        : "NONE",

    status,

    requires_approval:
      true,

    approved_by:
      "TEST_ANALYST",

    approved_at:
      new Date(),

    simulation:
      true,

    execution_result:
      null,

    error:
      null,

    executed_at:
      null,

    completed_at:
      null,

    save_count:
      0,

    async save() {
      this.save_count +=
        1;

      return this;
    },
  };
}


run().catch(
  error => {
    console.error(
      "SOAR adapter integration tests failed:"
    );

    console.error(
      error
    );

    process.exit(1);
  }
);
