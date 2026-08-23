// require("dotenv").config();

// const axios = require("axios");
// const connectDB = require("./config/db");
// const { extractFeatures } = require("./services/featureExtractor");

// async function test() {
//   try {
//     await connectDB();

//     console.log("\nExtracting features from MongoDB...");

//     const features = await extractFeatures("192.168.1.101", 5);

//     if (!features) {
//       console.log("No recent telemetry found.");
//       process.exit(0);
//     }

//     console.log("\nExtracted Features:");
//     console.log(features);

//     console.log("\nSending features to SAOM-AI ML service...");

//     const response = await axios.post(
//       "http://127.0.0.1:8000/predict",
//       features
//     );

//     console.log("\nML Prediction:");
//     console.log(response.data);

//     process.exit(0);

//   } catch (error) {
//     console.error("\nML integration test failed:");

//     if (error.response) {
//       console.error(error.response.data);
//     } else {
//       console.error(error.message);
//     }

//     process.exit(1);
//   }
// }

// test();
require("dotenv").config();

const connectDB = require("./config/db");
const { extractFeatures } = require("./services/featureExtractor");
const { detectWithML } = require("./services/mlDetectionService");

async function test() {
  try {
    await connectDB();

    console.log("\nExtracting features from MongoDB...");

    const features = await extractFeatures("192.168.1.101", 5);

    if (!features) {
      console.log("No recent telemetry found.");
      process.exit(0);
    }

    console.log("\nExtracted Features:");
    console.log(features);

    console.log("\nSending features through ML detection service...");

    const result = await detectWithML(features);

    console.log("\nML Detection Result:");
    console.log(result);

    process.exit(0);

  } catch (error) {
    console.error("\nML integration test failed:");
    console.error(error.message);
    process.exit(1);
  }
}

test();