require("dotenv").config();

const mongoose = require("mongoose");

const connectDB = require("./config/db");
const { extractFeatures } = require("./services/featureExtractor");

async function test() {
  try {
    console.log("Connecting to MongoDB...");

    await connectDB();

    console.log("Testing feature extraction...");

    const features = await extractFeatures(
      "203.0.113.50",
      5
    );

    console.log("\nFEATURES:");
    console.log(
      JSON.stringify(features, null, 2)
    );

  } catch (error) {
    console.error(
      "\nFeature extraction test failed:"
    );

    console.error(error);

  } finally {
    await mongoose.connection.close();
  }
}

test();