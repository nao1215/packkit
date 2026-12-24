// Runs a function for test/packkit/zstd_hostile_test.gleam. JavaScript has no
// cap inside one thread, but its call stack ends a runaway recursion.
import { Ok, Error } from "../gleam.mjs";

export function run(fun) {
  try {
    return new Ok(fun());
  } catch {
    return new Error(undefined);
  }
}

export const on_javascript = () => true;
