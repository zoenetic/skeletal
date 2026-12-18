// A click on a pill: open that field in Skeletal's popup, if the folder is
// trusted and the path is a field's path. The popup asks skeletald for
// everything itself (and, started by an editor, asks with Skeletal's prompt
// before any copy or show); only the path goes along.

import type { ChildProcess, SpawnOptions } from "node:child_process";

import { fieldPath } from "./path.ts";

export type Spawn = (command: string, args: string[], options: SpawnOptions) => ChildProcess;

export interface OpenOptions {
  trusted: boolean;
  popup: string;
  spawn: Spawn;
  warn: (message: string) => void;
}

export function openField(arg: unknown, o: OpenOptions): boolean {
  if (!o.trusted) {
    o.warn("Trust this folder to open its sealed values in Skeletal.");
    return false;
  }
  const path = fieldPath(arg);
  if (path === undefined) {
    return false;
  }
  let child: ChildProcess;
  try {
    child = o.spawn(o.popup, ["--item", path], {
      detached: true,
      stdio: "ignore",
      shell: false,
    });
  } catch {
    o.warn(NO_POPUP);
    return false;
  }
  child.on("error", () => o.warn(NO_POPUP));
  child.unref();
  return true;
}

const NO_POPUP = "Couldn't open Skeletal's popup. Is skel-popup installed?";
