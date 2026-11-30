// Environment lookup for test/packkit/property_config.gleam.
import { Ok, Error } from "../gleam.mjs";

export function getenv(name) {
  const value = globalThis.process?.env?.[name];
  return value ? new Ok(value) : new Error(undefined);
}
