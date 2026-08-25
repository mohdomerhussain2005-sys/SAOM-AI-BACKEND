require("dotenv").config();

const mongoose = require("mongoose");

const connectDB = require("./config/db");
const Log = require("./models/Log");

async function test() {
  try {
    await connectDB();

    console.log("\nRecent SAOM-AI logs:\n");

    const logs = await Log.find({})
      .sort({ timestamp: -1 })
      .limit(10)
      .lean();

    console.log(
      JSON.stringify(logs, null, 2)
    );

  } catch (error) {
    console.error(error);

  } finally {
    await mongoose.connection.close();
  }
}

test();