const SOAR_MODES = Object.freeze({
  SIMULATION: "SIMULATION",
});


function getSoarMode() {
  return String(
    process.env.SOAR_MODE ||
      SOAR_MODES.SIMULATION
  )
    .trim()
    .toUpperCase();
}


function isSimulationMode() {
  return getSoarMode() === SOAR_MODES.SIMULATION;
}


function assertSimulationMode() {
  const mode =
    getSoarMode();

  if (
    mode !== SOAR_MODES.SIMULATION
  ) {
    const error =
      new Error(
        `SOAR_MODE=${mode} is not supported. Only simulation execution is enabled.`
      );

    error.statusCode =
      501;

    error.code =
      "SOAR_MODE_UNSUPPORTED";

    error.mode =
      mode;

    throw error;
  }

  return mode;
}


module.exports = {
  SOAR_MODES,
  getSoarMode,
  isSimulationMode,
  assertSimulationMode,
};
