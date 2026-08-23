function generateTelemetry(finding) {
  const events = [];

  switch (finding.attack_type) {
    case "BRUTE_FORCE":
      for (let i = 0; i < 10; i++) {
        events.push({
          event_type: "LOGIN_FAILED",
          source_ip: finding.source_ip,
          destination_ip: finding.source_ip,
          port: 22,
          protocol: "TCP",
          raw_log: `Failed SSH login attempt ${i + 1} from ${finding.source_ip}`,
        });
      }
      break;

    case "PORT_SCAN":
      for (const port of [21, 22, 23, 80, 443, 445, 3389]) {
        events.push({
          event_type: "PORT_SCAN_ATTEMPT",
          source_ip: finding.source_ip,
          destination_ip: finding.source_ip,
          port,
          protocol: "TCP",
          raw_log: `Connection attempt to port ${port} from ${finding.source_ip}`,
        });
      }
      break;

    case "MALWARE":
      events.push(
        {
          event_type: "SUSPICIOUS_PROCESS",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: null,
          protocol: "TCP",
          raw_log: `Suspicious process detected on ${finding.hostname}`,
        },
        {
          event_type: "SUSPICIOUS_FILE",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: null,
          protocol: "TCP",
          raw_log: `Suspicious file activity detected on ${finding.hostname}`,
        },
        {
          event_type: "PROCESS_NETWORK_CONNECTION",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: 443,
          protocol: "TCP",
          raw_log: `Suspicious outbound connection from ${finding.hostname}`,
        }
      );
      break;

    case "RANSOMWARE":
      events.push(
        {
          event_type: "MASS_FILE_MODIFICATION",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: null,
          protocol: "TCP",
          raw_log: `Large number of files modified on ${finding.hostname}`,
        },
        {
          event_type: "FILE_ENCRYPTION_ACTIVITY",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: null,
          protocol: "TCP",
          raw_log: `Potential file encryption activity detected on ${finding.hostname}`,
        },
        {
          event_type: "SUSPICIOUS_PROCESS",
          source_ip: finding.source_ip,
          destination_ip: null,
          port: null,
          protocol: "TCP",
          raw_log: `Suspicious process associated with ransomware activity`,
        }
      );
      break;

    default:
      events.push({
        event_type: "UNKNOWN_ACTIVITY",
        source_ip: finding.source_ip,
        destination_ip: null,
        port: null,
        protocol: "TCP",
        raw_log: `Unknown security activity detected on ${finding.hostname}`,
      });
  }

  return events;
}

module.exports = { generateTelemetry };