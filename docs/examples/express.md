# Express login example

This is an illustrative example, not a complete authentication implementation. It shows the login
events to emit at each decision point. Real authentication also needs rate limiting, password
hashing, session storage, CSRF protection, and more.

```ts
import { Router } from "express";
import {
  authn_login_fail,
  authn_login_fail_max,
  authn_login_lock,
  authn_login_success,
  authn_login_successafterfail,
  createSecurityLogger,
  input_validation_fail,
  session_created,
} from "owasp/vocab";

import { checkPassword, createSession, getUserById, toUserResponse } from "../auth.js";
import { rootLogger } from "../logger.js";

const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOCK_WINDOW_MS = 5 * 60 * 1000;

const router = Router();

router.post("/login", async (req, res, next) => {
  try {
    const userId = String(req.body?.userId ?? "").trim();
    const password = String(req.body?.password ?? "");

    // requestId is added to the request by your request-context middleware.
    const logger = rootLogger.child({ requestId: req.requestId });
    const security = createSecurityLogger(logger, { appid: "netportal_auth" });

    if (!userId) {
      security.emit(input_validation_fail("userId", "unknown"), {}, "Login request missing userId");
      return res.status(401).send("Invalid username or password.");
    }

    if (!password) {
      security.emit(
        input_validation_fail("password", userId),
        { userId },
        "Login request missing password",
      );
      return res.status(401).send("Invalid username or password.");
    }

    const user = await getUserById(userId);

    if (!user) {
      security.emit(
        authn_login_fail(userId),
        { userId, reason: "unknown_user" },
        "Login failed: user does not exist",
      );
      return res.status(401).send("Invalid username or password.");
    }

    if (user.locked) {
      security.emit(
        authn_login_fail(userId),
        { userId, reason: "locked" },
        "Login failed: account is locked",
      );
      return res.status(423).send("Account is locked. Please contact support.");
    }

    if (!(await checkPassword(user.password, password))) {
      const withinLockWindow = user.lastFailedLoginAttempt > Date.now() - LOCK_WINDOW_MS;

      if (!withinLockWindow) {
        user.failedLoginAttempts = 0;
      }

      user.failedLoginAttempts += 1;
      user.lastFailedLoginAttempt = Date.now();

      if (user.failedLoginAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
        security.emit(
          authn_login_fail_max(userId, MAX_FAILED_LOGIN_ATTEMPTS),
          { userId, attempts: user.failedLoginAttempts },
          `Login fail limit of ${MAX_FAILED_LOGIN_ATTEMPTS} attempts reached`,
        );

        const reason = "maxretries";
        security.emit(
          authn_login_lock(userId, reason),
          { userId, reason },
          `Login locked because ${reason} was reached`,
        );

        user.locked = true;
        await user.save();

        return res
          .status(429)
          .send(
            `You have reached the login fail limit of ${MAX_FAILED_LOGIN_ATTEMPTS} attempts. Please wait 5 minutes and try again.`,
          );
      }

      security.emit(
        authn_login_fail(userId),
        { userId, attempts: user.failedLoginAttempts },
        "Login failed: invalid password",
      );

      await user.save();
      return res.status(401).send("Invalid username or password.");
    }

    if (user.failedLoginAttempts > 0) {
      security.emit(
        authn_login_successafterfail(userId, user.failedLoginAttempts),
        { userId, attempts: user.failedLoginAttempts },
        `Login succeeded after ${user.failedLoginAttempts} failed attempts`,
      );
    } else {
      security.emit(authn_login_success(userId), { userId }, "Login succeeded");
    }

    user.failedLoginAttempts = 0;
    await user.save();

    res.cookie("session", createSession(user), {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
    });

    security.emit(session_created(userId), { userId }, "Session created");

    return res.status(200).send(toUserResponse(user));
  } catch (err) {
    next(err);
  }
});

export default router;
```

## What gets logged

| Scenario                 | Event                                       | Level  |
| ------------------------ | ------------------------------------------- | ------ |
| Missing `userId`         | `input_validation_fail`                     | `WARN` |
| Missing password         | `input_validation_fail`                     | `WARN` |
| Unknown user             | `authn_login_fail`                          | `WARN` |
| Locked account attempt   | `authn_login_fail`                          | `WARN` |
| Wrong password           | `authn_login_fail`                          | `WARN` |
| Maximum attempts reached | `authn_login_fail_max` + `authn_login_lock` | `WARN` |
| Success after failures   | `authn_login_successafterfail`              | `INFO` |
| Normal success           | `authn_login_success`                       | `INFO` |
| Session created          | `session_created`                           | `INFO` |

The adapter chooses the level; the messages are for humans and the context is for queries. Alert on
rates of `authn_login_fail` and on `authn_login_lock`, not on a single failed login. See the
[monitoring guide](../vocab-monitoring.md) for alert design.
