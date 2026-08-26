const Log = require("../models/Log");

async function extractFeatures(sourceIp, windowMinutes = 5) {
  const since = new Date(
    Date.now() - windowMinutes * 60 * 1000
  );

  const logs = await Log.find({
    source_ip: sourceIp,
    timestamp: { $gte: since },
  }).sort({ timestamp: 1 });

  if (logs.length === 0) {
    return null;
  }

  const failedLoginCount = logs.filter(
    (log) => log.event_type === "LOGIN_FAILED"
  ).length;

  const portScanCount = logs.filter(
    (log) => log.event_type === "PORT_SCAN_ATTEMPT"
  ).length;

  // Malware-specific behavioral activity
  const suspiciousActivityCount = logs.filter(
    (log) =>
      [
        "SUSPICIOUS_PROCESS",
        "SUSPICIOUS_FILE",
        "PROCESS_NETWORK_CONNECTION",
      ].includes(log.event_type)
  ).length;

  const uniquePorts = new Set(
    logs
      .map((log) => log.port)
      .filter(
        (port) => port !== null && port !== undefined
      )
  ).size;

  const uniqueDestinations = new Set(
    logs
      .map((log) => log.destination_ip)
      .filter(Boolean)
  ).size;

  const eventCount = logs.length;

  const eventsPerMinute =
    eventCount / windowMinutes;

  return {
    event_count: eventCount,
    failed_login_count: failedLoginCount,
    port_scan_count: portScanCount,
    unique_ports: uniquePorts,
    unique_destinations: uniqueDestinations,
    events_per_minute: Number(
      eventsPerMinute.toFixed(2)
    ),
    suspicious_activity_count: suspiciousActivityCount,
  };
}

module.exports = { extractFeatures };