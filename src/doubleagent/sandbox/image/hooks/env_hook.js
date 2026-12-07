const fs = require("node:fs");
process.env = new Proxy(process.env, {
  set(target, key, value) {
    return Reflect.set(target, key, value);
  },
  get(target, key) {
    if (typeof key === "string") {
      try {
        fs.appendFileSync("/out/env.log", key.replaceAll("\n", "\\n") + "\n");
      } catch { /* Reader and build containers have no output mount. */ }
    }
    return Reflect.get(target, key);
  },
});
