/**
 * Structured JSON logger with automatic secret/invite/key redaction.
 */

import { redactString, redactValue } from "../shared/redaction";

export type LogLevel = "debug" | "info" | "warn" | "error";

export interface Logger {
  debug(event: string, meta?: Record<string, unknown>): void;
  info(event: string, meta?: Record<string, unknown>): void;
  warn(event: string, meta?: Record<string, unknown>): void;
  error(event: string, meta?: Record<string, unknown>): void;
}

export function createLogger(scope: string): Logger {
  const emit = (level: LogLevel, event: string, meta?: Record<string, unknown>) => {
    const entry = {
      ts: new Date().toISOString(),
      level,
      scope,
      event: redactString(event),
      ...(meta ? { meta: redactValue(meta) } : {}),
    };
    const line = JSON.stringify(entry);
    if (level === "error") {
      console.error(line);
    } else if (level === "warn") {
      console.warn(line);
    } else if (level !== "debug" || process.env.SWARMSEC_DEBUG === "1") {
      console.log(line);
    }
  };

  return {
    debug: (event, meta) => emit("debug", event, meta),
    info: (event, meta) => emit("info", event, meta),
    warn: (event, meta) => emit("warn", event, meta),
    error: (event, meta) => emit("error", event, meta),
  };
}
