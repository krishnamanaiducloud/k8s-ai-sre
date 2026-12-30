#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { parse } from "@babel/parser";

const html = readFileSync(new URL("../app/static/index.html", import.meta.url), "utf8");
const scripts = [...html.matchAll(/<script[^>]*type=["']text\/babel["'][^>]*>([\s\S]*?)<\/script>/gi)];

if (!scripts.length) {
  console.error("No text/babel script blocks found in app/static/index.html");
  process.exit(1);
}

for (const [index, match] of scripts.entries()) {
  try {
    parse(match[1], {
      sourceType: "script",
      plugins: ["jsx", "classProperties", "optionalChaining", "nullishCoalescingOperator"],
      errorRecovery: false,
    });
  } catch (err) {
    console.error(`JSX syntax check failed in script block ${index + 1}`);
    console.error(err.message);
    process.exit(1);
  }
}

console.log(`JSX syntax check passed for ${scripts.length} text/babel block(s)`);
