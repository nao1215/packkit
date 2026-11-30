//// The metamon configuration every property and fuzz test runs with.
////
//// The tests replay one fixed seed by default, so `gleam test` checks the
//// same inputs on every run. Mutation testing depends on that: with a new
//// seed per run, a mutant that only some inputs reach was killed on one
//// weekly run and lived on the next, and the gate failed on code that had
//// not changed.
////
//// `PACKKIT_PROPERTY_SEED` overrides the seed: `random` draws a new one for
//// every property (the nightly job does this), and an integer replays the
//// seed that a failure report printed.

import gleam/int
import gleam/option.{None, Some}
import metamon

const fixed_seed = 20_261_130

pub fn config() -> metamon.Config {
  let seed = case getenv("PACKKIT_PROPERTY_SEED") {
    Ok("random") -> None
    Ok(value) ->
      case int.parse(value) {
        Ok(seed) -> Some(seed)
        Error(Nil) ->
          panic as "PACKKIT_PROPERTY_SEED must be `random` or an integer"
      }
    Error(Nil) -> Some(fixed_seed)
  }
  metamon.Config(..metamon.default_config(), seed:)
}

@external(erlang, "packkit_property_ffi", "getenv")
@external(javascript, "./packkit_property_ffi.mjs", "getenv")
fn getenv(name: String) -> Result(String, Nil)
