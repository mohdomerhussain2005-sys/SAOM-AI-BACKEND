function generateTelemetry(finding) {
  const events = [];

  // ------------------------------------------------------------
  // SOURCE / DESTINATION
  // ------------------------------------------------------------

  const sourceIp = finding.source_ip || null;
  const destinationIp =
    finding.destination_ip ||
    finding.destination_ip_address ||
    null;

  const destinationHostname =
    finding.destination_hostname ||
    finding.hostname ||
    "unknown";

  switch (finding.attack_type) {
    // ----------------------------------------------------------
    // BRUTE FORCE
    // ----------------------------------------------------------

    case "BRUTE_FORCE":
      for (let i = 0; i < 10; i++) {
        events.push({
          event_type: "LOGIN_FAILED",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: 22,

          protocol: "TCP",

          raw_log:
            `Failed SSH login attempt ${i + 1} ` +
            `from ${sourceIp} ` +
            `against ${destinationHostname}`,
        });
      }
      break;

    // ----------------------------------------------------------
    // PORT SCAN
    // ----------------------------------------------------------

    case "PORT_SCAN":
      for (const port of [
        21,
        22,
        23,
        80,
        443,
        445,
        3389,
      ]) {
        events.push({
          event_type: "PORT_SCAN_ATTEMPT",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port,

          protocol: "TCP",

          raw_log:
            `Connection attempt to ${destinationHostname} ` +
            `on port ${port} from ${sourceIp}`,
        });
      }
      break;

    // ----------------------------------------------------------
    // MALWARE
    // ----------------------------------------------------------

    case "MALWARE":
      events.push(
        {
          event_type: "SUSPICIOUS_PROCESS",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: null,

          protocol: "TCP",

          raw_log:
            `Suspicious process detected on ${destinationHostname}`,
        },

        {
          event_type: "SUSPICIOUS_FILE",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: null,

          protocol: "TCP",

          raw_log:
            `Suspicious file activity detected on ${destinationHostname}`,
        },

        {
          event_type: "PROCESS_NETWORK_CONNECTION",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: 443,

          protocol: "TCP",

          raw_log:
            `Suspicious network activity involving ${destinationHostname} ` +
            `from ${sourceIp}`,
        }
      );
      break;

    // ----------------------------------------------------------
    // RANSOMWARE
    // ----------------------------------------------------------

    case "RANSOMWARE":
      events.push(
        {
          event_type: "MASS_FILE_MODIFICATION",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: null,

          protocol: "TCP",

          raw_log:
            `Large number of files modified on ${destinationHostname}`,
        },

        {
          event_type: "FILE_ENCRYPTION_ACTIVITY",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: null,

          protocol: "TCP",

          raw_log:
            `Potential file encryption activity detected on ` +
            `${destinationHostname}`,
        },

        {
          event_type: "SUSPICIOUS_PROCESS",

          source_ip: sourceIp,

          destination_ip: destinationIp,

          port: null,

          protocol: "TCP",

          raw_log:
            `Suspicious process associated with ransomware activity ` +
            `on ${destinationHostname}`,
        }
      );
      break;

    // ----------------------------------------------------------
    // DEFAULT
    // ----------------------------------------------------------

    default:
      events.push({
        event_type: "UNKNOWN_ACTIVITY",

        source_ip: sourceIp,

        destination_ip: destinationIp,

        port: null,

        protocol: "TCP",

        raw_log:
          `Unknown security activity detected involving ` +
          `${destinationHostname} from ${sourceIp}`,
      });
  }

  return events;
}

module.exports = {
  generateTelemetry,
};