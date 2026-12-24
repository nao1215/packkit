//// Regression tests for Zstandard frames that did not decode back to the
//// input.
////
//// - The repeated offsets carry over from one block of a frame to the next
////   (RFC 8478 section 3.1.1.5), but the encoder started every block from
////   the initial 1, 4 and 8.
//// - Rounding rare symbols of an FSE table up to one state could take more
////   states than the most frequent symbol had, which left that symbol with
////   zero or a negative number of states.
////
//// They also cover valid frames that ended in "Maximum call stack size
//// exceeded" on JavaScript, because the decoder called itself from inside a
//// `result.try` callback for every sequence, block or frame.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import packkit
import packkit/codec
import packkit/fixture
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

pub fn many_sequences_in_one_block_test() -> Nil {
  let assert Ok(payload) = bit_array.base64_decode(many_sequences)
  assert bit_array.byte_size(payload) == 3123
  assert_round_trip(payload)
}

pub fn many_blocks_of_text_test() -> Nil {
  let payload = fixture.words(seed: 7, count: 44_000)
  assert bit_array.byte_size(payload) > 262_144
  assert_round_trip(payload)
}

pub fn many_blocks_in_one_frame_test() -> Nil {
  // A frame of 20000 raw blocks of one byte. The last one has its flag set.
  let block = <<{ 1 * 8 }:size(24)-little, "a":utf8>>
  let last = <<{ 1 * 8 + 1 }:size(24)-little, "a":utf8>>
  let frame = <<
    0xFD2FB528:size(32)-little,
    // No content size, a window of 1 KiB.
    0x00,
    0x00,
    copies(block, 19_999):bits,
    last:bits,
  >>
  assert packkit.decompress(frame, with: codec.Zstd)
    == Ok(copies(<<"a":utf8>>, 20_000))
}

pub fn many_frames_test() -> Nil {
  // Empty skippable frames with the first and the last of their 16 magic
  // numbers, then data frames of one byte each.
  let skippable = <<
    0x184D2A50:size(32)-little,
    0:size(32),
    0x184D2A5F:size(32)-little,
    0:size(32),
  >>
  let assert Ok(frame) = packkit.compress(<<"a":utf8>>, with: codec.Zstd)
  let stream = <<
    copies(skippable, 10_000):bits,
    copies(frame, 20_000):bits,
  >>
  assert packkit.decompress(stream, with: codec.Zstd)
    == Ok(copies(<<"a":utf8>>, 20_000))
}

pub fn long_zero_run_in_a_table_description_test() -> Nil {
  // The literal-length table starts with the log 5 and a count of zero,
  // then 80000 flags that each skip three more symbols.
  let body = <<
    // No literals, one sequence, a described literal-length table.
    0x00,
    0x01,
    0x80,
    0x10,
    0xFE,
    copies(<<0xFF>>, 20_000):bits,
  >>
  let frame = <<
    0xFD2FB528:size(32)-little,
    0x00,
    0x00,
    { bit_array.byte_size(body) * 8 + 5 }:size(24)-little,
    body:bits,
  >>
  assert packkit.decompress(frame, with: codec.Zstd)
    == Error(codec.InvalidData(
      message: "truncated zstd literal_length FSE distribution zero-RLE flag",
    ))
}

fn copies(piece: BitArray, count: Int) -> BitArray {
  list.repeat(piece, count) |> bit_array.concat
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

// Random copies of earlier bytes: 3123 bytes that pack into one block with
// several hundred sequences.
const many_sequences: String =
  "LHaiPMQUe4K0fddKgS50JVy49Kmp6VwGNLYO7wynOeC2Xd0sZ/OE1VyRMf36LHaiLHaiPCx2oix2"
  <> "ojwsdqIsdqI8LHaiPCx2ojxcuPQsdqI8LHaiPCx2oix2ot0sZ/MsdqI8LHaiPCx2ojwsdqIsdqI8"
  <> "LHaiPCx2ojwsdqI8LHaiPCx2oix2ojyE1VwsdqI8LHaiPCx2ojw8XLgsdqI8LHYsdqI89Cx2LHai"
  <> "PIK0fdcsdqIsdqIsdqIsdqIsdqIsdqI8LHaiPCx2ojwsdqIsdqI8ojwsqelcBix2ojwsdqIsdqIs"
  <> "dqI8LHaiPCx2ojyE1Vx2LHaiLHaiPCx2onaiPCx2oix2ogY0thR7gix2okqBLnQsdqI8LHaiPCx2"
  <> "og7vDCx2orZd3Sxn84TVXJEsdqI8BjS2LHaiPCx2oix2oix2oix2oix2oix2oix2ojwsdqJ2ojws"
  <> "dqJ2ojwsLHai3Sx2oix2ojwsdqI8LHYsdqIsdqJ2ojwsdqI8ojyE1Sx2ojw8LHaiLHaiLCx2ooTV"
  <> "XCx2LHaiLHaiLHaiPDxcuCx2ojwsdqI8LHaiPHYsdqI8gix2ojwsdqI8LHaiLHaiPCx2oix2ojws"
  <> "dqI8LHaiPCx2oix2ojyiLHaiPCx2onaiPCx2oix2LHaiPDwsdqI8LHaiPITVXHYsdqI8ojwsLHai"
  <> "PCx2oix2ojyiBjQsdqI8ot0sZ4EudCx2oix2oqI8LKIsdqIsdqIsdqI8LGfzhNVckSyiLHaiLHai"
  <> "ojwsLHaiLHaiPHaiLHb0qanpLHaiLHaiPCx2oix2oix2onaiPCwsdqLdLHaiLHaiLHaiPHaiPCx2"
  <> "oix2dqI8PCx2oix2ojzVLHaiLHaiPKIsdqIsLHaihNVcLHYsLHaiPCx2ojwsdqIsdqI8LHaiojws"
  <> "dqI8LHaiPDyCLHYsdqIsdqI8LHaidqI8LHaiLCx2ojx2ojx2oix2ojx2onaiPCVcuPQ8LHZcBjS2"
  <> "LHaiLDngtqI8PGfzhDwsdjH9+ixcdix2ojyiPKI8LKIsdqKiLHaiPKIGojwsdjyi3Sz0LHZ0LHai"
  <> "LHYsdqIsoix2oizzLHaiPCx2ojwsdqI8LHaiLHaiPCx2ojwsdqI8dnaidqIsdvSpdqIsdnaiojw8"
  <> "LHYsdqI8dqI8LKI8LCx2ot0sPCx2dqIsdqI8djx2PHaiLH3XLDw8LHaiLHaiPNUsdnaiLKI8oiyi"
  <> "PCwsdqIs1VwsdiwsdqI8LHaiPHaidqI8LHaiLHaiPCyiPCx2ojwsdqI8dlwGPCx2ojwsdjwsdjws"
  <> "dqIsdqIsdqKiPHaiLHYsdqJKgS50JVy49Cx2ojwGNLYs7wwsduC2ojw8Z/OEojwsLHaiPDwsLCx2"
  <> "oqI8ojwsoix2oqIsdqIsdqIsdqIsdqLdLPSidqI8dqIsdqIsLCx2onaiLPMsdqIsdqKiPCx2ojws"
  <> "dnaidqI8LHaiPCx2LHai3aJ2oix2oix2oiwsdqKELHaidix2oix2oix2ojwsLLgsdqI8LHZ2oix2"
  <> "ojx2PHY8PIIsfdcsLHaiPCx2oix2ojx2dqIsdqKiLKI8PCx2ojwsdqIsdix2ojwsdqI8dqJ2ojws"
  <> "dqIsdix2ojw8LHaiPCx2ojyEXAY8LHaiLHaiLCx2ojwsdqJ2oiwsdqI8dqIsPKLdLEqBLnQlXLj0"
  <> "LHaiPAaiLHaiDCx2LHaiPCxn8zwsdpEsoix2oiwsLHY8LCyiPCyiLHaioix29AaiPCx2oix2ojws"
  <> "dqIsdqIsdqI8diwsLHaidqIs8yx2oix2oqI8ojwsdix2onaiPDwsdix2onYsdqJ2oix2LHaiLHai"
  <> "LCx2ooQsdqJ2LHaiLHaiLHaiPCwsuCyiLCx2oqI8LHaiPHY8djw8gix91ywsLHaiPCx2onaiPHZ2"
  <> "oiw8LHaiojw8LHaiPCx2oix2LHQsdrj0PCx2XAY0PCx2oix2LHaiPDxnPCx2onYx/fosXHYsdqIs"
  <> "djyiPHaiPCyioix2ojyiBtcsLHY8ot0sSoEudCVcuPQsdqI8BqIsdqIs8yx2dqI8dqI8LHaiPCx2"
  <> "oiyiLCwsdqI8LHaiPHZ2dqKiLHb0qXYsLHaiLHaiPCx2oix2onaiPCyiPCwsdqLdLDzzLHaiLHY8"
  <> "LHaidjx2oix9dqI8PCx2LHaidqIsdnZ2oiyiPKIsdqIsLHaihCx2LHYsLCx2LHYsdqJ2onYsdqIs"
  <> "LHaiojwsdqI8dix2onaiPH3XLCwsdqLXLDw8LHaiPHaiLDwsdqKiPDwsdqI8LHaiSoEudCVcuPQs"
  <> "dqI8BjQ8LHaiLHYsdqI8PGfzhKJ2dnai+ixcdix2oix2PKI8dqI8LDwsdnaiLHaiLHaiLHai3Sz0"
  <> "gS50JXaiLCx2ojwGoix2oizzLHZ2ojx2onaiPKI8LHaiLHaiPCwsdqIsdiw8dnaidqIsdqI8dqIs"
  <> "LHaihKI8LHYsdqIsdqIsdqI8LCx2ot0sPCx2dqIsdqI8djx2PDyiLH12ojw8LHaiLCx2ojwsdnai"
  <> "LKI8LHaiPDwsdqI8LHYsdiwsdqI8LHaionaidqI8LHaiLHYsdqI8PDx2LHaidqI8hFwGPCx2oix2"
  <> "ojwsdqI8dqIsPCx2oqI8PCx2ojwsdqJKLHaiojx29Cx2ojwGoix2ogwsdix2ojwsZ/M8LHZ2dqIs"
  <> "dqIsdqI8PCwsojwsoix2oqJ2dqIsojwsdqIsdqLdLHaiLHaiLHaiLHaiLCx2onaiLCx2onaiPHai"
  <> "dqI8ojwsdqIsdqI8LCx2dnaiLHaidqIsdix2oix2oiwsdqKEojwsdix2oix2oix2ojwsLHai3aI8"
  <> "LKIsdix2ojx2PHY8PIIsfdeiPITVgS50JaJ2ojx2dqIsdqI8dqI8PCx2ojwsdqIsdix0LHa49Dyi"
  <> "LHaiNDwsdqIsdix2ojx2oix2dqJ2ojyEXAY8LHaiLHY8oixcdjx2oiw8LHY8ogY8LHaiPCx2oix2"
  <> "dqKiXLj0LHaiPAaiLHaiDPMsdnY8dqJ28zwsojwsdqIsoix2ojw8LKI8LHaiLHYsdnZ2oiyiLCx2"
  <> "oix2ot0sdqIsdqJ2ojwsdqIsLHaidqIsLHaidqI8dqJ2onY8dix2oiyiPDwsdix2oqIsdnZ2djyE"
  <> "XAaiLHaiLCx2ooQsdqIsLHaiLHaiLHaidqJ2LKLdoix2oix2LHaiPHYsdqI8LHai1ywshNWBLnQl"
  <> "LHaiPHZ2oix2ojx2ojw8LHY8PCwsoix2LHQlXLj0LHaiPAY0PCx2oix2LHaiPHaiLHaidnaiPIQs"
  <> "XHYsdqIsdjyiLKIsdqI8LHZ2oix2BjwsdqI8LHYs9IEuonaiuPQsdqI8LKIsdqIM8yx2dqJ2onbz"
  <> "ojyiPHaiPAZcdiyiPDwsojwsdqIsdix2LHaiPHaiLHaiooSiPDyCLCx2onaiLHaiLHaidqI8LDws"
  <> "dqJ2ojx2onY8djx2LHaidqI8PCx2LCwsdqI8LHZ2oiyiPCx2ojw8LHb0LHZ2oiwsdqIsdix2oqIs"
  <> "dqIsoiwsLHaiLHaiPKIsdqJ2onYsdqKiLCyEdqIsdqI8LHaiPDyCLHaidqKiPDwsdjw8LCyiSiws"
  <> "dCVcdvQsdqI8BjQ8LKIMLHYsdqI8dqIsPCx2dqI8hCw8PCx2PDwsLHaiLKIsdjwsdjyCLHYGPCx2"
  <> "ojws3Sx2oix2oqK49Cx2oiwsdqJ2ogzzojwGNDx2onaidqI8LHaiLHaiLKI8PCyiPCx2onZ2ojws"
  <> "dqIsdqIsLHaihKI8PHYsdqKidqIsdqIsLCx2oix2oiyiLHZ2oix2djx2LHYsdqKiLDw8LIEudCV2"
  <> "ojw8dnaioqJ2onaiPDwsdvQsdnaiLHYsLHaiLHaidqIsoiyiLCwsdnYsdqI8oiwsdnai3Sx2hFwG"
  <> "dqI8LCx2oqIsXHY8dqIsPCx2oqI8PCx2ojwsLKIsdnaioly49PQsdqIGoix2ogyiLHYsPHaidiw8"
  <> "LKI8LHaELDyiPCx2PCyidqIsoix2PCx2dqIsoiw8LHaidqLdLHaiLHaidqI8LHaiLCx2onaiLCyi"
  <> "LKKiPHZ2oix2PHYsdqIsojw8LHYsdqKiLHZ2dnaiLHaiPCx2oiwsdqKELKIsdqIsdqJ2oix29IEu"
  <> "oiyi3aIsdqIsdnaiLHZ2PHaiPCx2otcsLIQsgS50JXaiPDx2dqKionaidqI8"
