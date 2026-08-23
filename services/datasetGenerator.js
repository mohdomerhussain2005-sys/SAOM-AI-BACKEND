// function generateDataset(size = 100) {
//   const dataset = [];

//   for (let i = 0; i < size; i++) {
//     const attackTypes = [
//       "NORMAL",
//       "BRUTE_FORCE",
//       "PORT_SCAN",
//       "MALWARE",
//       "RANSOMWARE",
//     ];

//     const label =
//       attackTypes[Math.floor(Math.random() * attackTypes.length)];

//     let features;

//     switch (label) {
//       case "NORMAL":
//         features = {
//           event_count: randomInt(1, 5),
//           failed_login_count: randomInt(0, 1),
//           port_scan_count: 0,
//           unique_ports: randomInt(1, 2),
//           unique_destinations: randomInt(1, 2),
//           events_per_minute: randomFloat(0.2, 2),
//         };
//         break;

//       case "BRUTE_FORCE":
//         features = {
//           event_count: randomInt(6, 30),
//           failed_login_count: randomInt(5, 25),
//           port_scan_count: 0,
//           unique_ports: 1,
//           unique_destinations: 1,
//           events_per_minute: randomFloat(3, 15),
//         };
//         break;

//       case "PORT_SCAN":
//         features = {
//           event_count: randomInt(7, 30),
//           failed_login_count: randomInt(0, 2),
//           port_scan_count: randomInt(5, 25),
//           unique_ports: randomInt(5, 20),
//           unique_destinations: randomInt(1, 5),
//           events_per_minute: randomFloat(5, 20),
//         };
//         break;

//       case "MALWARE":
//         features = {
//           event_count: randomInt(5, 20),
//           failed_login_count: randomInt(0, 3),
//           port_scan_count: randomInt(0, 3),
//           unique_ports: randomInt(1, 5),
//           unique_destinations: randomInt(2, 10),
//           events_per_minute: randomFloat(2, 12),
//         };
//         break;

//       case "RANSOMWARE":
//         features = {
//           event_count: randomInt(20, 100),
//           failed_login_count: randomInt(0, 5),
//           port_scan_count: randomInt(0, 2),
//           unique_ports: randomInt(1, 4),
//           unique_destinations: randomInt(1, 3),
//           events_per_minute: randomFloat(10, 50),
//         };
//         break;
//     }

//     dataset.push({
//       ...features,
//       label,
//     });
//   }

//   return dataset;
// }

// function randomInt(min, max) {
//   return Math.floor(Math.random() * (max - min + 1)) + min;
// }

// function randomFloat(min, max) {
//   return Number(
//     (Math.random() * (max - min) + min).toFixed(2)
//   );
// }

// module.exports = { generateDataset };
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
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

function randomFloat(min, max) {
  return Number(
    (Math.random() * (max - min) + min).toFixed(2)
  );
}

module.exports = { generateDataset };