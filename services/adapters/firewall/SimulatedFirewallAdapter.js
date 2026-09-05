const { SOAR_MODES } =
  require("../../../config/soar");

const FirewallAdapter =
  require("./FirewallAdapter");


class SimulatedFirewallAdapter extends FirewallAdapter {
  constructor() {
    super({
      adapter:
        "SIMULATED_FIREWALL",

      mode:
        SOAR_MODES.SIMULATION,
    });
  }


  async blockIp(ip) {
    const target =
      this.requireTarget(
        "BLOCK_IP",
        ip,
        "IP address"
      );

    return this.buildSuccessResult({
      operation:
        "BLOCK_IP",

      target,

      message:
        `Simulated firewall block executed for ${target}.`,
    });
  }


  async unblockIp(ip) {
    const target =
      this.requireTarget(
        "UNBLOCK_IP",
        ip,
        "IP address"
      );

    return this.buildSuccessResult({
      operation:
        "UNBLOCK_IP",

      target,

      message:
        `Simulated firewall unblock executed for ${target}.`,
    });
  }


  async blockPort(
    port,
    protocol
  ) {
    const normalized =
      normalizePortTarget(
        port,
        protocol
      );

    if (
      !normalized.port
    ) {
      this.rejectOperation(
        "BLOCK_PORT",
        "SIMULATED_FIREWALL requires a port for BLOCK_PORT."
      );
    }

    return this.buildSuccessResult({
      operation:
        "BLOCK_PORT",

      target:
        normalized.port,

      message:
        `Simulated firewall port block executed for ${normalized.port}/${normalized.protocol}.`,

      details: {
        protocol:
          normalized.protocol,
      },
    });
  }


  async allowIp(ip) {
    const target =
      this.requireTarget(
        "ALLOW_IP",
        ip,
        "IP address"
      );

    return this.buildSuccessResult({
      operation:
        "ALLOW_IP",

      target,

      message:
        `Simulated firewall allow rule executed for ${target}.`,
    });
  }
}


function normalizePortTarget(
  port,
  protocol
) {
  const raw =
    port === null ||
    port === undefined
      ? ""
      : String(port).trim();

  const parts =
    raw.split(/[/:]/);

  return {
    port:
      parts[0]
        ? parts[0].trim()
        : "",

    protocol:
      String(
        protocol ||
          parts[1] ||
          "TCP"
      )
        .trim()
        .toUpperCase(),
  };
}


module.exports =
  SimulatedFirewallAdapter;
