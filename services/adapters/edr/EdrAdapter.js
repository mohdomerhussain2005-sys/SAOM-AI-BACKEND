const BaseAdapter =
  require("../BaseAdapter");


class EdrAdapter extends BaseAdapter {
  async isolateAsset() {
    this.rejectOperation(
      "ISOLATE_ASSET",
      "EDR adapter does not implement ISOLATE_ASSET.",
      501
    );
  }


  async unisolateAsset() {
    this.rejectOperation(
      "UNISOLATE_ASSET",
      "EDR adapter does not implement UNISOLATE_ASSET.",
      501
    );
  }


  async runEndpointScan() {
    this.rejectOperation(
      "RUN_ENDPOINT_SCAN",
      "EDR adapter does not implement RUN_ENDPOINT_SCAN.",
      501
    );
  }


  async collectForensics() {
    this.rejectOperation(
      "COLLECT_FORENSICS",
      "EDR adapter does not implement COLLECT_FORENSICS.",
      501
    );
  }
}


module.exports =
  EdrAdapter;
