"use strict";
const fs = require("node:fs");
const path = require("node:path");
fs.writeFileSync("/work/BUILD-INVOKED", "trusted build entered\n");
const value = require(path.join(process.cwd(), "node_modules/fixture-parent"));
if (value !== 42) throw new Error("Wrong approved dependency bytes");
fs.writeFileSync("/work/BUILD-RAN", "approved offline build: 42\n");
