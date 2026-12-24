//// Hostile Zstandard frames of a few bytes that made the decoder use memory
//// without a limit. The reference decoder rejects each of them, and accepts
//// the frames here that are exactly at a limit.
////
//// Every decode runs under a memory and time cap, so a decoder that does not
//// stop fails the test instead of taking the machine down.

import gleam/bit_array
import gleam/bool
import gleam/list
import packkit
import packkit/codec

@external(erlang, "packkit_capped_ffi", "run")
@external(javascript, "./packkit_capped_ffi.mjs", "run")
fn run_capped(decode: fn() -> a) -> Result(a, Nil)

fn decode(frame: BitArray) -> Result(Result(BitArray, codec.CodecError), Nil) {
  run_capped(fn() { packkit.decompress(frame, with: codec.Zstd) })
}

fn invalid(message: String) -> Result(Result(BitArray, codec.CodecError), Nil) {
  Ok(Error(codec.InvalidData(message:)))
}

// One compressed block in a frame with a window of 128 MiB.
fn frame(block: BitArray) -> BitArray {
  let header = bit_array.byte_size(block) * 8 + 2 * 2 + 1
  <<0xFD2FB528:size(32)-little, 0x00, 0x88, header:size(24)-little, block:bits>>
}

pub fn weight_table_that_reads_no_bits_ends_test() -> Nil {
  // The only weight has all 32 states of its table, so no state reads a bit
  // and the end of the bitstream never comes.
  let block = <<0x12, 0x80, 0x01, 0x04, 0xF0, 0x03, 0x00, 0x04, 0x01, 0x00>>
  assert bit_array.byte_size(frame(block)) == 19
  assert decode(frame(block)) == invalid("huf: invalid weight stream")
}

pub fn at_most_255_weights_test() -> Nil {
  // Weights 1, 1, 1 and then zeros. The decoder derives one more weight, so
  // 255 of them describe all 256 byte values.
  let weights_255 = <<
    0x42, 0x80, 0x03, 0x0B, 0xD0, 0x0F, 0, 0, 0, 0, 0, 0, 0, 0x24, 0x24, 0x18,
    0x01, 0x00,
  >>
  let weights_256 = <<
    0x42, 0x80, 0x03, 0x0B, 0xD0, 0x0F, 0, 0, 0, 0, 0, 0, 0xA0, 0x24, 0x24, 0x18,
    0x01, 0x00,
  >>
  let assert Ok(Ok(literals)) = decode(frame(weights_255))
  assert bit_array.byte_size(literals) == 4
  assert decode(frame(weights_256)) == invalid("huf: invalid weight stream")
}

pub fn huffman_codes_have_at_most_12_bits_test() -> Nil {
  // Code lengths 1, 2, 3 and so on. The lookup table doubles with every bit,
  // and weights of 15 reach 4 million entries.
  let codes_of_12_bits = <<
    0x42, 0x00, 0x02, 0x8B, 0xCB, 0xA9, 0x87, 0x65, 0x43, 0x21, 0x1F, 0x00,
  >>
  let codes_of_13_bits = <<
    0x42, 0x40, 0x02, 0x8C, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x1F, 0x00,
  >>
  let largest = <<0x12, 0x80, 0x10, 0xFF, copies(0xFF, 64):bits, 0x01, 0x00>>
  let assert Ok(Ok(literals)) = decode(frame(codes_of_12_bits))
  assert bit_array.byte_size(literals) == 4
  assert decode(frame(codes_of_13_bits))
    == invalid("huf: invalid weight stream")
  assert decode(frame(largest)) == invalid("huf: invalid weight stream")
}

pub fn a_block_decodes_to_at_most_128_kib_test() -> Nil {
  // One literal and one match that repeats it.
  let block = fn(extra) {
    <<0x1C, 0, 0, 0, 1, 0x54, 1, 0, 52, extra:size(16)-little, 1>>
  }
  let assert Ok(Ok(largest)) = decode(frame(block(131_071 - 65_539)))
  assert bit_array.byte_size(largest) == 131_072
  assert decode(frame(block(131_072 - 65_539)))
    == invalid("zstd block decodes to more than 128 KiB")
}

pub fn a_zero_run_reaches_the_last_symbol_test() -> Nil {
  // The match-length table skips 52 symbols to give the last one, 52, all of
  // its states. The block is one literal and a match of 70000 bytes.
  let block = <<
    0x1C, 0, 0, 0, 1, 0x58, 1, 0, 0x10, 0xFE, 0xFF, 0xFF, 0xFF, 0xE7, 0x07, 0x6D,
    0x11, 0x20,
  >>
  let assert Ok(Ok(output)) = decode(frame(block))
  assert bit_array.byte_size(output) == 70_001
}

pub fn many_long_matches_in_one_block_test() -> Nil {
  // 127 matches of 131074 bytes from 270 bytes of input. JavaScript has no
  // memory cap here, so it decodes only the test above.
  use <- bool.guard(when: on_javascript(), return: Nil)
  let block = <<
    0x1C,
    0,
    0,
    0,
    127,
    0x54,
    1,
    0,
    52,
    copies(0xFF, 254):bits,
    1,
  >>
  assert decode(frame(block))
    == invalid("zstd block decodes to more than 128 KiB")
}

pub fn a_long_zero_run_is_not_stored_test() -> Nil {
  // The literal-length table skips 6 million symbols, far past the last one.
  use <- bool.guard(when: on_javascript(), return: Nil)
  let block = <<
    0,
    1,
    0x80,
    0x10,
    0xFE,
    copies(0xFF, 500_000):bits,
    0,
    0,
    0,
    1,
  >>
  let assert Ok(_) = decode(frame(block))
  Nil
}

@external(erlang, "packkit_capped_ffi", "on_javascript")
@external(javascript, "./packkit_capped_ffi.mjs", "on_javascript")
fn on_javascript() -> Bool

fn copies(byte: Int, count: Int) -> BitArray {
  list.repeat(<<byte>>, count) |> bit_array.concat
}
