//// Brotli encoder round-trip tests.  Each test encodes a known
//// payload with `brotli.encode`, decodes it back with `brotli.decode`,
//// and asserts the round-trip matches.

import gleam/bit_array
import gleeunit/should
import packkit
import packkit/codec
import packkit/fixture
import packkit/internal/brotli

pub fn empty_round_trips_test() -> Nil {
  let payload = <<>>
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

pub fn short_text_round_trips_test() -> Nil {
  let payload = <<"hello, brotli!":utf8>>
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

pub fn repeated_text_round_trips_test() -> Nil {
  let payload = repeat_bytes(<<"abc":utf8>>, 100)
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

pub fn full_byte_range_round_trips_test() -> Nil {
  let payload = byte_range_cycle(0, 256, <<>>)
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

/// LZ77: 1 KiB of identical bytes collapses to a single repeated-byte
/// match per command — exercises the `(insert_len=0, copy_len=100,
/// distance=1)` IC cell that uses cell_idx 6 with explicit distance.
pub fn lz77_kibibyte_zeros_round_trips_test() -> Nil {
  let payload = make_zeros(1024, <<>>)
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

/// LZ77: a 50-fold repeated phrase produces a mix of (insert, copy)
/// commands with distances above the short-distance window — covers
/// the long-distance prefix codes (16+) on the distance Huffman.
pub fn lz77_repeated_phrase_round_trips_test() -> Nil {
  let payload = repeat_bytes(<<"Lorem ipsum dolor sit amet ":utf8>>, 50)
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  let assert Ok(decoded) = packkit.decompress(encoded, with: codec.Brotli)
  decoded |> should.equal(payload)
}

fn repeat_bytes(value: BitArray, times: Int) -> BitArray {
  case times {
    0 -> <<>>
    _ -> bit_array.concat([value, repeat_bytes(value, times - 1)])
  }
}

fn byte_range_cycle(n: Int, target: Int, acc: BitArray) -> BitArray {
  case n >= target {
    True -> acc
    False -> byte_range_cycle(n + 1, target, <<acc:bits, n>>)
  }
}

fn make_zeros(remaining: Int, acc: BitArray) -> BitArray {
  case remaining {
    0 -> acc
    _ -> make_zeros(remaining - 1, <<acc:bits, 0>>)
  }
}

/// LZ77: the match finder hashes the four bytes at each position, so
/// 2397 bytes of text drawn from six words pack into 445. A hash that
/// mixed in other bytes would miss most matches and still round-trip.
pub fn lz77_finds_the_matches_in_word_text_test() -> Nil {
  let payload = fixture.words(seed: 7, count: 400)
  let assert Ok(encoded) = brotli.encode(bytes: payload)
  assert bit_array.byte_size(encoded) <= 470
  packkit.decompress(encoded, with: codec.Brotli)
  |> should.equal(Ok(payload))
}

/// No string of four bytes repeats, so only the literals-only metablock
/// can make the payload smaller.
pub fn skewed_literals_without_matches_get_smaller_test() -> Nil {
  let payload = fixture.no_matches(alphabet: 13, count: 1000)
  let assert Ok(encoded) = packkit.compress(payload, with: codec.Brotli)
  assert bit_array.byte_size(encoded) < 700
  assert packkit.decompress(encoded, with: codec.Brotli) == Ok(payload)
}
