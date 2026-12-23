//// Regression tests for Zstandard frames that did not decode back to the
//// input.
////
//// - The repeated offsets carry over from one block of a frame to the next
////   (RFC 8878 section 3.1.1.5), but the encoder started every block from
////   the initial 1, 4 and 8.
//// - Rounding rare symbols of an FSE table up to one state could take more
////   states than the most frequent symbol had, which left that symbol with
////   zero or a negative number of states.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import packkit
import packkit/codec
import packkit/internal/checksum

// The encoder cuts its input into blocks of this many bytes.
const block_size = 16_383

pub fn repeated_offsets_carry_over_to_the_next_block_test() -> Nil {
  // The first block leaves 2 as the latest offset. The run in the second
  // block has offset 1, which came back as "cdcdcd...".
  assert_round_trip(<<full_block_of("ab"):bits, "cdddddddddddddddd":utf8>>)
}

pub fn blocks_without_sequences_keep_the_repeated_offsets_test() -> Nil {
  let run = <<"cdddddddddddddddd":utf8>>
  // An RLE block in between.
  assert_round_trip(<<
    full_block_of("ab"):bits,
    full_block_of("z"):bits,
    run:bits,
  >>)
  // A raw block in between. Its only match, at offset 5, is not used, so
  // the offset 5 of the last block is a new one.
  assert_round_trip(<<
    full_block_of("ab"):bits,
    noise(block_size - 8):bits,
    "xyzPQxyz":utf8,
    string.repeat("12345", 8):utf8,
  >>)
}

pub fn many_rare_match_lengths_leave_states_for_the_common_one_test() -> Nil {
  // Matches of every length from 3 to 34, with lengths 3 and 4 three times:
  // 36 sequences with 32 match-length codes in a table of 32 states.
  let phrases = ["0123456789:;<=>?@ABCDEFGHIJKLMNOPQR", "abcde", "vwxyz"]
  let payload =
    phrases
    |> list.map(shrinking_prefixes)
    |> string.concat
    |> bit_array.from_string
  assert bit_array.byte_size(payload) == 651
  assert_round_trip(payload)
}

pub fn excess_that_fits_comes_from_the_most_frequent_length_test() -> Nil {
  // Lengths 3 to 32, with 3 and 4 four times. The excess of two states fits
  // in the three that length 3 has, so this frame was never corrupt and its
  // bytes stay as they were.
  let payload =
    ["0123456789:;<=>?@ABCDEFGHIJKLMNOP", "abcde", "vwxyz", "ijklm"]
    |> list.map(shrinking_prefixes)
    |> string.concat
    |> bit_array.from_string
  assert_round_trip(payload)
  let assert Ok(packed) = packkit.compress(payload, with: codec.Zstd)
  assert checksum.crc32(data: packed) == 0x541E381D
}

fn assert_round_trip(payload: BitArray) -> Nil {
  let assert Ok(packed) = packkit.compress(payload, with: codec.Zstd)
  assert packkit.decompress(packed, with: codec.Zstd) == Ok(payload)
}

fn full_block_of(phrase: String) -> BitArray {
  let assert Ok(block) =
    string.repeat(phrase, block_size)
    |> bit_array.from_string
    |> bit_array.slice(at: 0, take: block_size)
  block
}

// The phrase, then its prefixes from one character less down to three.
fn shrinking_prefixes(phrase: String) -> String {
  int.range(
    from: string.length(phrase) - 1,
    to: 2,
    with: phrase,
    run: fn(acc, length) {
      acc <> string.slice(from: phrase, at_index: 0, length:)
    },
  )
}

fn noise(size: Int) -> BitArray {
  noise_loop(20_261_223, size, <<>>)
}

fn noise_loop(seed: Int, size: Int, acc: BitArray) -> BitArray {
  case size {
    0 -> acc
    _ -> {
      // Park-Miller: the product stays below 2^53 on JavaScript.
      let seed = seed * 16_807 % 2_147_483_647
      noise_loop(seed, size - 1, <<acc:bits, { seed / 65_536 }>>)
    }
  }
}
