//// Tests for the non-predefined FSE compression modes
//// (`RLE_Mode`, `FSE_Compressed_Mode`, and `Repeat_Mode`) in the
//// Zstandard sequences section.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import gleeunit/should
import packkit
import packkit/codec
import packkit/fixture

pub fn zstd_rejects_first_block_of_repeat_mode_with_clear_error_test() -> Nil {
  // Repeat_Mode reuses the previous block's FSE table, but the
  // first block of a frame has no prior table to fall back on, so
  // the decoder must surface a typed CodecInvalidData mentioning
  // Repeat_Mode rather than panicking or producing wrong output.
  //
  // Forged stream:
  // - magic 28b52ffd
  // - FHD 0x20 (Single_Segment=1, FCS_Flag=00 -> 1 byte FCS, no checksum)
  // - FCS 0x01 (output size = 1 byte)
  // - block header 0x1d 0x00 0x00 (last=1, type=2 compressed, size=3)
  // - block content (3 bytes):
  //   - literals header 0x00 (raw, size_format=0, regen=0)
  //   - sequences count 0x01 (1 sequence)
  //   - modes byte 0x30 (LL=0 predef, OF=3 repeat, ML=0 predef)
  let stream = <<
    0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x01, 0x1D, 0x00, 0x00, 0x00, 0x01, 0x30,
  >>
  case packkit.decompress(stream, with: codec.Zstd) {
    Error(codec.InvalidData(message: msg)) ->
      case string.contains(does: msg, contain: "Repeat_Mode") {
        True -> Nil
        False -> should.fail()
      }
    _ -> should.fail()
  }
}

pub fn zstd_rejects_first_block_ll_repeat_mode_test() -> Nil {
  // Same as above but with LL in Repeat_Mode.
  let stream = <<
    0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x01, 0x1D, 0x00, 0x00, 0x00, 0x01, 0xC0,
  >>
  case packkit.decompress(stream, with: codec.Zstd) {
    Error(codec.InvalidData(message: msg)) ->
      case string.contains(does: msg, contain: "Repeat_Mode") {
        True -> Nil
        False -> should.fail()
      }
    _ -> should.fail()
  }
}

pub fn zstd_rejects_first_block_ml_repeat_mode_test() -> Nil {
  // Same as above but with ML in Repeat_Mode.
  let stream = <<
    0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x01, 0x1D, 0x00, 0x00, 0x00, 0x01, 0x0C,
  >>
  case packkit.decompress(stream, with: codec.Zstd) {
    Error(codec.InvalidData(message: msg)) ->
      case string.contains(does: msg, contain: "Repeat_Mode") {
        True -> Nil
        False -> should.fail()
      }
    _ -> should.fail()
  }
}

pub fn zstd_round_trips_a_block_with_fse_compressed_tables_test() -> Nil {
  // Text drawn from a few words gives hundreds of short matches with
  // skewed lengths and offsets, so the encoder picks FSE_Compressed_Mode
  // for all three alphabets and the decoder reads the table descriptions
  // back. The run of 64 bytes that occur nowhere else is a literal length
  // of exactly 64, the first value of literal-length code 25.
  let words = fixture.words(seed: 7, count: 150)
  let unique =
    int.range(from: 0x80, to: 0xC0, with: <<>>, run: fn(acc, byte) {
      <<acc:bits, byte>>
    })
  let payload = <<words:bits, unique:bits, words:bits>>
  let assert Ok(packed) = packkit.compress(payload, with: codec.Zstd)
  packkit.decompress(packed, with: codec.Zstd)
  |> should.equal(Ok(payload))
}

pub fn zstd_fse_compressed_tables_shrink_word_text_test() -> Nil {
  // The tables are normalised from the symbol counts; 2397 bytes of word
  // text pack into 467. A table that ignored the counts would still
  // decode, but the block would grow by more than a tenth.
  let assert Ok(packed) =
    packkit.compress(fixture.words(seed: 7, count: 400), with: codec.Zstd)
  assert bit_array.byte_size(packed) <= 480
}

pub fn zstd_round_trips_literal_lengths_at_code_boundaries_test() -> Nil {
  // A run of bytes that occur nowhere else between two copies of the same
  // text is one sequence with that many literals. These are the first
  // lengths of literal-length codes 16 to 26.
  let words = fixture.words(seed: 7, count: 150)
  [16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128]
  |> list.each(fn(length) {
    let unique =
      int.range(from: 0x80, to: 0x80 + length, with: <<>>, run: fn(acc, byte) {
        <<acc:bits, byte>>
      })
    let payload = <<words:bits, unique:bits, words:bits>>
    let assert Ok(packed) = packkit.compress(payload, with: codec.Zstd)
    packkit.decompress(packed, with: codec.Zstd)
    |> should.equal(Ok(payload))
  })
}
