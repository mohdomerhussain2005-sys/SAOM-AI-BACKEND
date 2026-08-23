const axios = require("axios");

const ML_SERVICE_URL = "http://127.0.0.1:8000";

async function detectWithML(features) {
  try {
    const response = await axios.post(
      `${ML_SERVICE_URL}/predict`,
      features,
      {
        timeout: 5000,
      }
    );

    return response.data;

  } catch (error) {
    console.error("ML Detection Service Error:");

    if (error.response) {
      console.error(error.response.data);
    } else {
      console.error(error.message);
    }

    return {
      success: false,
      error: "ML service unavailable",
    };
  }
}

module.exports = {
  detectWithML,
};