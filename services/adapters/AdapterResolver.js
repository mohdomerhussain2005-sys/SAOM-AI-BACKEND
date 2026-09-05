const { assertSimulationMode } =
  require("../../config/soar");

const SimulatedFirewallAdapter =
  require("./firewall/SimulatedFirewallAdapter");

const SimulatedEdrAdapter =
  require("./edr/SimulatedEdrAdapter");


const FIREWALL_ACTIONS =
  Object.freeze({
    BLOCK_IP:
      "blockIp",

    UNBLOCK_IP:
      "unblockIp",

    BLOCK_PORT:
      "blockPort",

    ALLOW_IP:
      "allowIp",
  });


const EDR_ACTIONS =
  Object.freeze({
    ISOLATE_ASSET:
      "isolateAsset",

    UNISOLATE_ASSET:
      "unisolateAsset",

    RUN_ENDPOINT_SCAN:
      "runEndpointScan",

    COLLECT_FORENSICS:
      "collectForensics",
  });


function isAdapterAction(
  actionType
) {
  return Boolean(
    FIREWALL_ACTIONS[actionType] ||
      EDR_ACTIONS[actionType]
  );
}


function getSupportedAdapterActions() {
  return Object.freeze([
    ...Object.keys(
      FIREWALL_ACTIONS
    ),
    ...Object.keys(
      EDR_ACTIONS
    ),
  ]);
}


async function executeWithAdapter(
  action
) {
  assertSimulationMode();

  const actionType =
    action?.action_type;

  if (
    FIREWALL_ACTIONS[actionType]
  ) {
    const adapter =
      new SimulatedFirewallAdapter();

    return executeFirewallAction(
      adapter,
      action
    );
  }

  if (
    EDR_ACTIONS[actionType]
  ) {
    const adapter =
      new SimulatedEdrAdapter();

    return executeEdrAction(
      adapter,
      action
    );
  }

  const error =
    new Error(
      `No adapter registered for ${actionType}.`
    );

  error.statusCode =
    400;

  error.code =
    "SOAR_ADAPTER_NOT_FOUND";

  throw error;
}


function executeFirewallAction(
  adapter,
  action
) {
  switch (
    action.action_type
  ) {
    case "BLOCK_IP":
      return adapter.blockIp(
        action.target
      );

    case "UNBLOCK_IP":
      return adapter.unblockIp(
        action.target
      );

    case "BLOCK_PORT":
      return adapter.blockPort(
        action.target,
        action.protocol
      );

    case "ALLOW_IP":
      return adapter.allowIp(
        action.target
      );

    default:
      return adapter.rejectOperation(
        action.action_type,
        `Firewall adapter rejected the requested operation: ${action.action_type}.`
      );
  }
}


function executeEdrAction(
  adapter,
  action
) {
  switch (
    action.action_type
  ) {
    case "ISOLATE_ASSET":
      return adapter.isolateAsset(
        action.target
      );

    case "UNISOLATE_ASSET":
      return adapter.unisolateAsset(
        action.target
      );

    case "RUN_ENDPOINT_SCAN":
      return adapter.runEndpointScan(
        action.target
      );

    case "COLLECT_FORENSICS":
      return adapter.collectForensics(
        action.target
      );

    default:
      return adapter.rejectOperation(
        action.action_type,
        `EDR adapter rejected the requested operation: ${action.action_type}.`
      );
  }
}


module.exports = {
  FIREWALL_ACTIONS,
  EDR_ACTIONS,
  isAdapterAction,
  getSupportedAdapterActions,
  executeWithAdapter,
};
