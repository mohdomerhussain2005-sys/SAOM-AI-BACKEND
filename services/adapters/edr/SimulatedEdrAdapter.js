const { SOAR_MODES } =
  require("../../../config/soar");

const EdrAdapter =
  require("./EdrAdapter");


class SimulatedEdrAdapter extends EdrAdapter {
  constructor() {
    super({
      adapter:
        "SIMULATED_EDR",

      mode:
        SOAR_MODES.SIMULATION,
    });
  }


  async isolateAsset(asset) {
    const target =
      this.requireTarget(
        "ISOLATE_ASSET",
        asset,
        "asset"
      );

    return this.buildSuccessResult({
      operation:
        "ISOLATE_ASSET",

      target,

      message:
        `Simulated endpoint isolation executed for ${target}.`,
    });
  }


  async unisolateAsset(asset) {
    const target =
      this.requireTarget(
        "UNISOLATE_ASSET",
        asset,
        "asset"
      );

    return this.buildSuccessResult({
      operation:
        "UNISOLATE_ASSET",

      target,

      message:
        `Simulated endpoint unisolation executed for ${target}.`,
    });
  }


  async runEndpointScan(asset) {
    const target =
      this.requireTarget(
        "RUN_ENDPOINT_SCAN",
        asset,
        "asset"
      );

    return this.buildSuccessResult({
      operation:
        "RUN_ENDPOINT_SCAN",

      target,

      message:
        `Simulated endpoint scan started for ${target}.`,
    });
  }


  async collectForensics(asset) {
    const target =
      this.requireTarget(
        "COLLECT_FORENSICS",
        asset,
        "asset"
      );

    return this.buildSuccessResult({
      operation:
        "COLLECT_FORENSICS",

      target,

      message:
        `Simulated forensic collection requested for ${target}.`,
    });
  }
}


module.exports =
  SimulatedEdrAdapter;
