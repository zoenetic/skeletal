import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { openField, type Spawn } from "../src/open.ts";

function fake(fail?: "throw" | "error") {
  const calls: { command: string; args: string[]; options: object }[] = [];
  const warned: string[] = [];
  const spawn: Spawn = (command, args, options) => {
    calls.push({ command, args, options });
    if (fail === "throw") {
      throw new Error("ENOENT");
    }
    const child = new EventEmitter() as EventEmitter & { unref(): void };
    child.unref = () => {};
    if (fail === "error") {
      queueMicrotask(() => child.emit("error", new Error("ENOENT")));
    }
    return child as never;
  };
  return { calls, warned, opts: { trusted: true, popup: "skel-popup", spawn, warn: (m: string) => warned.push(m) } };
}

test("a field path opens the popup with --item, no shell", () => {
  const f = fake();
  assert.equal(openField("personal/github#password", f.opts), true);
  assert.deepEqual(f.calls[0].args, ["--item", "personal/github#password"]);
  assert.equal(f.calls[0].command, "skel-popup");
  assert.equal((f.calls[0].options as { shell: boolean }).shell, false);
  assert.deepEqual(f.warned, []);
});

test("a refused path never reaches spawn", () => {
  const f = fake();
  for (const bad of [undefined, 1, "x", "personal/github#a b", "-p/a#b", "p/a#b;rm -rf ~"]) {
    assert.equal(openField(bad, f.opts), false);
  }
  assert.equal(f.calls.length, 0);
});

test("an untrusted folder opens nothing", () => {
  const f = fake();
  assert.equal(openField("personal/github#password", { ...f.opts, trusted: false }), false);
  assert.equal(f.calls.length, 0);
  assert.equal(f.warned.length, 1);
});

test("a missing popup warns", async () => {
  const thrown = fake("throw");
  assert.equal(openField("personal/github#password", thrown.opts), false);
  assert.equal(thrown.warned.length, 1);
  const errored = fake("error");
  openField("personal/github#password", errored.opts);
  await new Promise((r) => setImmediate(r));
  assert.equal(errored.warned.length, 1);
});
