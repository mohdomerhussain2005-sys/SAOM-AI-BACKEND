const BaseAdapter =
  require("../BaseAdapter");


class FirewallAdapter extends BaseAdapter {
  async blockIp() {
    this.rejectOperation(
      "BLOCK_IP",
      "Firewall adapter does not implement BLOCK_IP.",
      501
    );
  }


  async unblockIp() {
    this.rejectOperation(
      "UNBLOCK_IP",
      "Firewall adapter does not implement UNBLOCK_IP.",
      501
    );
  }


  async blockPort() {
    this.rejectOperation(
      "BLOCK_PORT",
      "Firewall adapter does not implement BLOCK_PORT.",
      501
    );
  }


  async allowIp() {
    this.rejectOperation(
      "ALLOW_IP",
      "Firewall adapter does not implement ALLOW_IP.",
      501
    );
  }
}


module.exports =
  FirewallAdapter;
