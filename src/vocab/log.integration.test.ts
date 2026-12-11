import { afterAll, beforeEach, describe, expect, it } from "bun:test";
import { Writable } from "node:stream";

import bunyan from "bunyan";
import log4js from "log4js";
import pino from "pino";
import winston from "winston";
import Transport from "winston-transport";

import { authn_login_fail, authn_password_change_fail } from "./authentication.js";
import { createSecurityLogger } from "./log.js";

/**
 * Integration tests for the logger adapters, using the real packages.
 *
 * The unit tests cover level selection with fakes. These tests cover the two integration
 * shapes: object-first loggers (pino, bunyan) take the target directly, while message-first
 * loggers (winston, log4js) take the writer callback.
 */

function pinoCapture() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(chunk.toString());
      callback();
    },
  });
  const logger = pino({ base: null }, stream);
  return { lines, security: createSecurityLogger(logger) };
}

function bunyanCapture() {
  const records: Record<string, unknown>[] = [];
  const stream = {
    write(record: Record<string, unknown>) {
      records.push(record);
    },
  };
  const logger = bunyan.createLogger({
    name: "test",
    streams: [{ type: "raw", stream: stream as unknown as NodeJS.WritableStream }],
  });
  return { records, security: createSecurityLogger(logger) };
}

class CaptureTransport extends Transport {
  records: Record<string, unknown>[] = [];

  override log(info: Record<string, unknown>, callback: () => void) {
    this.records.push(info);
    callback();
  }
}

function winstonCapture() {
  const transport = new CaptureTransport();
  const logger = winston.createLogger({ transports: [transport] });
  const security = createSecurityLogger((level, record, message) => {
    logger.log(level, message, record);
  });
  return { logger, transport, security };
}

const log4jsEvents: log4js.LoggingEvent[] = [];
log4js.configure({
  appenders: {
    capture: {
      type: {
        configure: () => (event: log4js.LoggingEvent) => {
          log4jsEvents.push(event);
        },
      },
    },
  },
  categories: { default: { appenders: ["capture"], level: "all" } },
} as unknown as log4js.Configuration);

afterAll(async () => {
  await new Promise<void>((resolve) => log4js.shutdown(() => resolve()));
});

function log4jsCapture() {
  const logger = log4js.getLogger("integration");
  const security = createSecurityLogger((level, record, message) => {
    logger.log(level, message, record);
  });
  return security;
}

describe("pino integration", () => {
  it("emits WARN events at warn", () => {
    const { lines, security } = pinoCapture();
    security.emit(authn_login_fail("u"), { requestId: "r" }, "Login failed");
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] as string)).toMatchObject({
      level: 40,
      event: "authn_login_fail:u",
      requestId: "r",
      msg: "Login failed",
    });
  });

  it("emits CRITICAL events at error", () => {
    const { lines, security } = pinoCapture();
    security.emit(authn_password_change_fail("u"));
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] as string)).toMatchObject({
      level: 50,
      event: "authn_password_change_fail:u",
      msg: "authn_password_change_fail:u",
    });
  });
});

describe("bunyan integration", () => {
  it("emits WARN events at warn", () => {
    const { records, security } = bunyanCapture();
    security.emit(authn_login_fail("u"), { requestId: "r" }, "Login failed");
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      level: 40,
      event: "authn_login_fail:u",
      requestId: "r",
      msg: "Login failed",
    });
  });

  it("emits CRITICAL events at error", () => {
    const { records, security } = bunyanCapture();
    security.emit(authn_password_change_fail("u"));
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      level: 50,
      event: "authn_password_change_fail:u",
      msg: "authn_password_change_fail:u",
    });
  });
});

describe("winston integration", () => {
  it("emits WARN events at warn", () => {
    const { logger, transport, security } = winstonCapture();
    security.emit(authn_login_fail("u"), { requestId: "r" }, "Login failed");
    expect(transport.records).toHaveLength(1);
    expect(transport.records[0]).toMatchObject({
      level: "warn",
      message: "Login failed",
      event: "authn_login_fail:u",
      requestId: "r",
    });
    logger.close();
  });

  it("emits CRITICAL events at error", () => {
    const { logger, transport, security } = winstonCapture();
    security.emit(authn_password_change_fail("u"));
    expect(transport.records).toHaveLength(1);
    expect(transport.records[0]).toMatchObject({
      level: "error",
      message: "authn_password_change_fail:u",
      event: "authn_password_change_fail:u",
    });
    logger.close();
  });
});

describe("log4js integration", () => {
  beforeEach(() => {
    log4jsEvents.length = 0;
  });

  it("emits WARN events at warn", () => {
    const security = log4jsCapture();
    security.emit(authn_login_fail("u"), { requestId: "r" }, "Login failed");
    expect(log4jsEvents).toHaveLength(1);
    const event = log4jsEvents[0] as log4js.LoggingEvent;
    expect(event.level.levelStr).toBe("WARN");
    expect(event.data[0]).toBe("Login failed");
    expect(event.data[1]).toMatchObject({ event: "authn_login_fail:u", requestId: "r" });
  });

  it("emits CRITICAL events at error", () => {
    const security = log4jsCapture();
    security.emit(authn_password_change_fail("u"));
    expect(log4jsEvents).toHaveLength(1);
    const event = log4jsEvents[0] as log4js.LoggingEvent;
    expect(event.level.levelStr).toBe("ERROR");
    expect(event.data[0]).toBe("authn_password_change_fail:u");
    expect(event.data[1]).toMatchObject({ event: "authn_password_change_fail:u" });
  });
});
