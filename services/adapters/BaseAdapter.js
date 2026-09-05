class BaseAdapter {
  constructor({
    adapter,
    mode,
  }) {
    this.adapter =
      adapter;

    this.mode =
      mode;
  }


  buildSuccessResult({
    operation,
    target,
    message,
    details = {},
  }) {
    return {
      success:
        true,

      mode:
        this.mode,

      adapter:
        this.adapter,

      operation,

      target:
        target || null,

      message,

      simulation:
        this.mode === "SIMULATION",

      executed_at:
        new Date(),

      ...details,
    };
  }


  requireTarget(
    operation,
    target,
    label = "target"
  ) {
    const normalizedTarget =
      target === null ||
      target === undefined
        ? ""
        : String(target).trim();

    if (
      !normalizedTarget
    ) {
      this.rejectOperation(
        operation,
        `${this.adapter} requires a ${label} for ${operation}.`
      );
    }

    return normalizedTarget;
  }


  rejectOperation(
    operation,
    message,
    statusCode = 400
  ) {
    const error =
      new Error(
        message
      );

    error.statusCode =
      statusCode;

    error.code =
      "ADAPTER_OPERATION_REJECTED";

    error.adapter =
      this.adapter;

    error.operation =
      operation;

    error.mode =
      this.mode;

    throw error;
  }
}


module.exports =
  BaseAdapter;
