# Express login example

This is an illustrative example, not a complete authentication implementation. It shows where to
emit `authn_login_fail` and `authn_login_success` through a child logger. Real authentication needs
rate limiting, lockouts, password hashing, session management, and more.

```ts
import { Router } from "express";
import { authn_login_fail, authn_login_success, createSecurityLogger } from "owasp/vocab";

import { rootLogger } from "../logger.js";

const router = Router();

router.post("/login", async (req, res) => {
  const { userId, password } = req.body;
  const security = createSecurityLogger(rootLogger.child({ requestId: req.requestId }));

  const user = await getUserById(userId);
  if (!user || !(await checkPassword(user.password, password))) {
    security.emit(authn_login_fail(userId), { userId }, "Login failed");
    return res.status(401).send("Invalid username or password.");
  }

  security.emit(authn_login_success(userId), { userId }, "Login succeeded");
  return res.status(200).send(toUserResponse(user));
});

export default router;
```
