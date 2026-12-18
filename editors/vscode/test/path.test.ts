import { test } from "node:test";
import assert from "node:assert/strict";
import { fieldPath } from "../src/path.ts";

test("field paths pass", () => {
  assert.equal(fieldPath("personal/github#password"), "personal/github#password");
  assert.equal(fieldPath("work_2/my-bank.eu#pin"), "work_2/my-bank.eu#pin");
});

test("anything else is refused", () => {
  for (const bad of [
    undefined,
    42,
    "",
    "personal/github",
    "personal#github",
    "/github#password",
    "personal/#password",
    "personal/github#",
    "Personal/github#password",
    "personal/git hub#password",
    "personal/git/hub#password",
    "personal/github#pass#word",
    "personal/github#pass\nword",
    "-x/github#password",
    "personal/github#" + "a".repeat(257),
  ]) {
    assert.equal(fieldPath(bad), undefined, String(bad));
  }
});
