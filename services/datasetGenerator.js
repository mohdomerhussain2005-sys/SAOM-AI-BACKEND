function generateDataset(size = 100) {
  const dataset = [];

  const attackTypes = [
    "NORMAL",
    "BRUTE_FORCE",
    "PORT_SCAN",
    "MALWARE",
    "RANSOMWARE",
  ];

  for (let i = 0; i < size; i++) {
    const label =
      attackTypes[Math.floor(Math.random() * attackTypes.length)];

    let features;

    switch (label) {
      case "NORMAL":
        features = {
          event_count: randomInt(1, 20),
          failed_login_count: randomInt(0, 6),
          port_scan_count: randomInt(0, 2),
          unique_ports: randomInt(1, 6),
          unique_destinations: randomInt(1, 6),
          events_per_minute: randomFloat(0.2, 8),
          suspicious_activity_count: 0,
        };
        break;

      case "BRUTE_FORCE":
        features = {
          event_count: randomInt(5, 35),
          failed_login_count: randomInt(4, 25),
          port_scan_count: randomInt(0, 3),
          unique_ports: randomInt(1, 4),
          unique_destinations: randomInt(1, 5),
          events_per_minute: randomFloat(2, 18),
          suspicious_activity_count: 0,
        };
        break;

      case "PORT_SCAN":
        features = {
          event_count: randomInt(5, 40),
          failed_login_count: randomInt(0, 5),
          port_scan_count: randomInt(3, 25),
          unique_ports: randomInt(3, 20),
          unique_destinations: randomInt(1, 8),
          events_per_minute: randomFloat(2, 25),
          suspicious_activity_count: 0,
        };
        break;

      case "MALWARE":
        features = {
          event_count: randomInt(5, 45),
          failed_login_count: randomInt(0, 8),
          port_scan_count: randomInt(0, 8),
          unique_ports: randomInt(1, 10),
          unique_destinations: randomInt(2, 15),
          events_per_minute: randomFloat(1, 25),
          suspicious_activity_count: randomInt(2, 8),
        };
        break;

      case "RANSOMWARE":
        features = {
          event_count: randomInt(15, 100),
          failed_login_count: randomInt(0, 8),
          port_scan_count: randomInt(0, 5),
          unique_ports: randomInt(1, 8),
          unique_destinations: randomInt(1, 8),
          events_per_minute: randomFloat(5, 60),
          suspicious_activity_count: 0,
        };
        break;
    }

    dataset.push({
      ...features,
      label,
    });
  }

  return dataset;
}

function randomInt(min, max) {
  return Math.floor(
    Math.random() * (max - min + 1)
  ) + min;
}

function randomFloat(min, max) {
  return Number(
    (Math.random() * (max - min) + min).toFixed(2)
  );
}

module.exports = { generateDataset };