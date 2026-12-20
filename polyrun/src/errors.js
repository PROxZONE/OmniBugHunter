export class PolyError extends Error {
  constructor(message, exitCode = 2, hint = null) {
    super(message);
    this.name = 'PolyError';
    this.exitCode = exitCode;
    this.hint = hint;
  }
}
