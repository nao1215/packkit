//// Finite State Entropy (FSE) decoder primitives shared between the
//// Zstandard sequences section and any future LZFSE-style codec.
////
//// This module provides the three predefined FSE distributions that
//// Zstandard uses for literal_length, match_length, and offset symbols
//// (RFC 8478 §3.1.1.3.2.2), a state-table builder that turns a
//// normalized distribution into the per-state (symbol, nb_bits,
//// baseline) triple, and the backward bit reader the zstd sequences
//// decoder uses.

import gleam/dict
import gleam/int
import gleam/list
import gleam/result

/// Predefined Literals_Length distribution at accuracy_log 6.
fn predefined_literal_length() -> List(Int) {
  [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3,
    2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
  ]
}

/// Predefined Match_Length distribution at accuracy_log 6.
/// Matches `ML_defaultNorm` in the zstd reference (lib/common/zstd_internal.h):
/// the seven highest codes (46..52) are less-probable placeholders, not five.
fn predefined_match_length() -> List(Int) {
  [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1,
    -1, -1, -1,
  ]
}

/// Predefined Offset distribution at accuracy_log 5.
fn predefined_offset() -> List(Int) {
  [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1,
    -1, -1, -1, -1,
  ]
}

/// Predefined accuracy_log values for each predefined distribution.
pub fn predefined_literal_length_log() -> Int {
  6
}

pub fn predefined_match_length_log() -> Int {
  6
}

pub fn predefined_offset_log() -> Int {
  5
}

/// One entry in an FSE state-transition table.
pub type StateEntry {
  StateEntry(symbol: Int, nb_bits: Int, baseline: Int)
}

/// Build the per-state transition table for a normalized
/// distribution.  The `normalized` list assigns one count per symbol
/// (with `-1` representing a "less-probable" symbol that consumes a
/// single state in the low slots, per RFC 8478 §3.1.1.3.2.2).
///
/// The returned dict maps `state_index ∈ 0 .. (1 << accuracy_log) - 1`
/// to its `StateEntry`.  The streaming decoder uses the entry's
/// `symbol` to emit and `nb_bits` / `baseline` to compute the next
/// state value after reading the requested bits from the input.
pub fn build_state_table(
  normalized: List(Int),
  accuracy_log: Int,
) -> dict.Dict(Int, StateEntry) {
  let table_size = int.bitwise_shift_left(1, accuracy_log)
  let position_dict = assign_positions(normalized, table_size)
  let symbol_counts = real_counts(normalized, dict.new(), 0)
  // symbol_next[s] starts at the symbol's count (per zstd reference).
  // As we walk cells in order, each occurrence consumes one increment
  // and contributes to the cell's nb_bits + baseline.
  build_entries(
    position_dict,
    symbol_counts,
    dict.new(),
    accuracy_log,
    table_size,
    0,
    dict.new(),
  )
}

fn real_counts(
  normalized: List(Int),
  acc: dict.Dict(Int, Int),
  symbol: Int,
) -> dict.Dict(Int, Int) {
  case normalized {
    [] -> acc
    [n, ..rest] -> {
      let count = case n {
        -1 -> 1
        v -> v
      }
      real_counts(rest, dict.insert(acc, symbol, count), symbol + 1)
    }
  }
}

/// Distribute symbols across the table cells using the canonical
/// zstd "step = (table_size >> 1) + (table_size >> 3) + 3" cursor.
/// Less-probable symbols (`-1`) occupy the high cells in reverse.
fn assign_positions(
  normalized: List(Int),
  table_size: Int,
) -> dict.Dict(Int, Int) {
  let mask = table_size - 1
  let step =
    int.bitwise_shift_right(table_size, 1)
    + int.bitwise_shift_right(table_size, 3)
    + 3
  let high_threshold = table_size - 1
  let #(positions, next_high) =
    place_less_probable(normalized, 0, high_threshold, dict.new())
  // After consuming `(-1)` symbols, the normal-placement cursor must
  // skip the cells we have already reserved at the high end.  Using
  // `next_high` (= high_threshold - num_less_probable) as the new
  // threshold prevents the normal cursor from landing on them.
  place_normal(normalized, 0, 0, positions, mask, step, next_high)
}

fn place_less_probable(
  normalized: List(Int),
  symbol: Int,
  high_cursor: Int,
  acc: dict.Dict(Int, Int),
) -> #(dict.Dict(Int, Int), Int) {
  case normalized {
    [] -> #(acc, high_cursor)
    [n, ..rest] ->
      case n {
        -1 ->
          place_less_probable(
            rest,
            symbol + 1,
            high_cursor - 1,
            dict.insert(acc, high_cursor, symbol),
          )
        _ -> place_less_probable(rest, symbol + 1, high_cursor, acc)
      }
  }
}

fn place_normal(
  normalized: List(Int),
  cursor: Int,
  symbol: Int,
  positions: dict.Dict(Int, Int),
  mask: Int,
  step: Int,
  high_threshold: Int,
) -> dict.Dict(Int, Int) {
  case normalized {
    [] -> positions
    [n, ..rest] ->
      case n {
        v if v <= 0 ->
          place_normal(
            rest,
            cursor,
            symbol + 1,
            positions,
            mask,
            step,
            high_threshold,
          )
        v -> {
          let #(new_cursor, positions) =
            place_one_symbol(
              symbol,
              v,
              cursor,
              positions,
              mask,
              step,
              high_threshold,
            )
          place_normal(
            rest,
            new_cursor,
            symbol + 1,
            positions,
            mask,
            step,
            high_threshold,
          )
        }
      }
  }
}

fn place_one_symbol(
  symbol: Int,
  remaining: Int,
  cursor: Int,
  positions: dict.Dict(Int, Int),
  mask: Int,
  step: Int,
  high_threshold: Int,
) -> #(Int, dict.Dict(Int, Int)) {
  case remaining {
    0 -> #(cursor, positions)
    _ -> {
      let positions = dict.insert(positions, cursor, symbol)
      let new_cursor = advance_cursor(cursor, mask, step, high_threshold)
      place_one_symbol(
        symbol,
        remaining - 1,
        new_cursor,
        positions,
        mask,
        step,
        high_threshold,
      )
    }
  }
}

fn advance_cursor(
  cursor: Int,
  mask: Int,
  step: Int,
  high_threshold: Int,
) -> Int {
  let next = int.bitwise_and(cursor + step, mask)
  case next > high_threshold {
    True -> advance_cursor(next, mask, step, high_threshold)
    False -> next
  }
}

fn build_entries(
  positions: dict.Dict(Int, Int),
  counts: dict.Dict(Int, Int),
  symbol_next: dict.Dict(Int, Int),
  accuracy_log: Int,
  table_size: Int,
  state_index: Int,
  acc: dict.Dict(Int, StateEntry),
) -> dict.Dict(Int, StateEntry) {
  case state_index >= table_size {
    True -> acc
    False -> {
      let symbol = case dict.get(positions, state_index) {
        Ok(v) -> v
        Error(_) -> 0
      }
      let count = case dict.get(counts, symbol) {
        Ok(v) -> v
        Error(_) -> 1
      }
      // symbol_next[s] tracks the next "occurrence index + count" for
      // symbol s.  Per liblzma / libzstd, nb_bits =
      // accuracy_log - BIT_highbit32(symbol_next), and the new
      // baseline = (symbol_next << nb_bits) - table_size.  symbol_next
      // increments after every cell that contains s.
      let next_value = case dict.get(symbol_next, symbol) {
        Ok(v) -> v
        Error(_) -> count
      }
      let nb_bits = accuracy_log - high_bit_position(next_value)
      let baseline = int.bitwise_shift_left(next_value, nb_bits) - table_size
      let entry =
        StateEntry(symbol: symbol, nb_bits: nb_bits, baseline: baseline)
      build_entries(
        positions,
        counts,
        dict.insert(symbol_next, symbol, next_value + 1),
        accuracy_log,
        table_size,
        state_index + 1,
        dict.insert(acc, state_index, entry),
      )
    }
  }
}

/// Position of the highest set bit (0-indexed).  `high_bit_position(1)`
/// is `0`, `high_bit_position(2)` is `1`, `high_bit_position(4)` is `2`,
/// and so on.  Matches the `BIT_highbit32` helper used by liblzma /
/// libzstd in their FSE state-table builders.
pub fn high_bit_position(value: Int) -> Int {
  case value {
    n if n <= 1 -> 0
    _ -> 1 + high_bit_position(int.bitwise_shift_right(value, 1))
  }
}

/// Convenience: build the predefined Literals_Length state table.
pub fn predefined_literal_length_table() -> dict.Dict(Int, StateEntry) {
  build_state_table(
    predefined_literal_length(),
    predefined_literal_length_log(),
  )
}

/// Convenience: build the predefined Match_Length state table.
pub fn predefined_match_length_table() -> dict.Dict(Int, StateEntry) {
  build_state_table(predefined_match_length(), predefined_match_length_log())
}

/// Convenience: build the predefined Offset state table.
pub fn predefined_offset_table() -> dict.Dict(Int, StateEntry) {
  build_state_table(predefined_offset(), predefined_offset_log())
}

// -- distribution header helpers ----------------------------------------

/// Splits the bits of one distribution count: values below the short-form
/// limit take one bit less. Returns the count and the bits it used.
pub fn split_distribution_count(
  value: Int,
  threshold: Int,
  remaining: Int,
  bit_count: Int,
) -> #(Int, Int) {
  let max_val = 2 * threshold - 1 - remaining
  case int.bitwise_and(value, threshold - 1) < max_val {
    True -> #(int.bitwise_and(value, threshold - 1), bit_count - 1)
    False -> {
      let raw = int.bitwise_and(value, 2 * threshold - 1)
      let adjusted = case raw >= threshold {
        True -> raw - max_val
        False -> raw
      }
      #(adjusted, bit_count)
    }
  }
}

/// Halves `threshold` and takes a bit off `bit_count` until `threshold` is
/// not above `remaining`.
pub fn shrink_threshold(
  threshold: Int,
  bit_count: Int,
  remaining: Int,
) -> #(Int, Int) {
  case remaining >= threshold || threshold <= 1 {
    True -> #(threshold, bit_count)
    False -> shrink_threshold(threshold / 2, bit_count - 1, remaining)
  }
}

/// Prepends `count` zeros to `acc`.
pub fn prepend_zeros(count: Int, acc: List(Int)) -> List(Int) {
  case count {
    0 -> acc
    _ -> prepend_zeros(count - 1, [0, ..acc])
  }
}

/// Pads `counts` with zeros at the end up to `target` counts.
pub fn pad_distribution(counts: List(Int), target: Int) -> List(Int) {
  list.append(counts, list.repeat(0, target - list.length(counts)))
}

// -- backward bit reader ------------------------------------------------

/// Bit reader that consumes the FSE / Huffman bitstream from its end,
/// MSB-first within each byte, after skipping the standard zstd
/// "highest-bit-as-marker" padding.
pub opaque type BackwardReader {
  BackwardReader(buffer: Int, bits: Int, source_rev: List(Int))
}

/// Create a backward bit reader from the raw bitstream bytes.  The
/// last byte must contain at least one set bit (the marker); all
/// bits above the marker are padding and are skipped.
pub fn new_backward_reader(
  bytes: BitArray,
) -> Result(BackwardReader, FseError) {
  let bytes_rev = bytes_to_reverse_list(bytes, [])
  case bytes_rev {
    [] -> Error(FseEmptyBitstream)
    [last, ..rest] -> {
      let high = high_bit_position(last)
      case last == 0 {
        True -> Error(FseEmptyBitstream)
        False -> {
          // Drop the marker bit (highest set bit) but keep the bits
          // below it as the initial buffer.
          let bits_below = high
          let mask = int.bitwise_shift_left(1, bits_below) - 1
          let initial = int.bitwise_and(last, mask)
          Ok(BackwardReader(buffer: initial, bits: bits_below, source_rev: rest))
        }
      }
    }
  }
}

/// Decoder error type for the FSE / zstd bitstream layer.
pub type FseError {
  FseEmptyBitstream
  FseTruncated
}

/// Read `count` bits from the bitstream MSB-first.
pub fn read_backward_bits(
  reader: BackwardReader,
  count: Int,
) -> Result(#(Int, BackwardReader), FseError) {
  let reader = refill_backward(reader, count)
  case reader.bits >= count {
    False -> Error(FseTruncated)
    True -> {
      let shift = reader.bits - count
      let mask = int.bitwise_shift_left(1, count) - 1
      let value =
        int.bitwise_and(int.bitwise_shift_right(reader.buffer, shift), mask)
      let leftover_mask = int.bitwise_shift_left(1, shift) - 1
      Ok(#(
        value,
        BackwardReader(
          buffer: int.bitwise_and(reader.buffer, leftover_mask),
          bits: shift,
          source_rev: reader.source_rev,
        ),
      ))
    }
  }
}

/// Read `count` bits MSB-first.  Any shortfall (fewer than `count`
/// bits remain in the bitstream) is padded with zeros on the LSB
/// side, matching the zstd reference Huffman decoder's behaviour of
/// allowing over-consumption against an implicit zero-padded end.
/// Returns `FseEmptyBitstream` only when zero bits are left to read.
pub fn read_backward_bits_padded(
  reader: BackwardReader,
  count: Int,
) -> Result(#(Int, BackwardReader), FseError) {
  let reader = refill_backward(reader, count)
  case reader.bits >= count {
    True -> read_backward_bits(reader, count)
    False ->
      case reader.bits {
        0 -> Error(FseEmptyBitstream)
        available -> {
          let pad = count - available
          let mask = int.bitwise_shift_left(1, available) - 1
          let value =
            int.bitwise_and(reader.buffer, mask)
            |> int.bitwise_shift_left(pad)
          Ok(#(
            value,
            BackwardReader(buffer: 0, bits: 0, source_rev: reader.source_rev),
          ))
        }
      }
  }
}

fn refill_backward(reader: BackwardReader, needed: Int) -> BackwardReader {
  case reader.bits >= needed {
    True -> reader
    False ->
      case reader.source_rev {
        [byte, ..rest] -> {
          let new_buffer =
            int.bitwise_or(int.bitwise_shift_left(reader.buffer, 8), byte)
          refill_backward(
            BackwardReader(
              buffer: new_buffer,
              bits: reader.bits + 8,
              source_rev: rest,
            ),
            needed,
          )
        }
        [] -> reader
      }
  }
}

fn bytes_to_reverse_list(bytes: BitArray, acc: List(Int)) -> List(Int) {
  case bytes {
    <<b, rest:bytes>> -> bytes_to_reverse_list(rest, [b, ..acc])
    _ -> acc
  }
}

// -- zstd sequence code tables -----------------------------------------

/// `LL_base[code]` — baseline literal-length added to the extra-bit
/// value drawn from the bitstream after a literal-length code.
pub fn ll_base(code: Int) -> Int {
  case code {
    n if n >= 0 && n <= 15 -> n
    16 -> 16
    17 -> 18
    18 -> 20
    19 -> 22
    20 -> 24
    21 -> 28
    22 -> 32
    23 -> 40
    24 -> 48
    25 -> 64
    26 -> 128
    27 -> 256
    28 -> 512
    29 -> 1024
    30 -> 2048
    31 -> 4096
    32 -> 8192
    33 -> 16_384
    34 -> 32_768
    35 -> 65_536
    _ -> 0
  }
}

/// `LL_bits[code]` — extra bits to read for a literal-length code.
pub fn ll_extra_bits(code: Int) -> Int {
  // Matches the reference zstd `LL_bits` table (RFC 8478 §3.1.1.3.2.1.1).
  case code {
    n if n >= 0 && n <= 15 -> 0
    n if n >= 16 && n <= 19 -> 1
    n if n >= 20 && n <= 21 -> 2
    n if n >= 22 && n <= 23 -> 3
    24 -> 4
    25 -> 6
    26 -> 7
    27 -> 8
    28 -> 9
    29 -> 10
    30 -> 11
    31 -> 12
    32 -> 13
    33 -> 14
    34 -> 15
    35 -> 16
    _ -> 0
  }
}

/// `ML_base[code]` — baseline match-length added to the extra-bit
/// value.  Match lengths are stored relative to 3, so code 0 already
/// gives length 3.
pub fn ml_base(code: Int) -> Int {
  case code {
    n if n >= 0 && n <= 31 -> 3 + n
    32 -> 35
    33 -> 37
    34 -> 39
    35 -> 41
    36 -> 43
    37 -> 47
    38 -> 51
    39 -> 59
    40 -> 67
    41 -> 83
    42 -> 99
    43 -> 131
    44 -> 259
    45 -> 515
    46 -> 1027
    47 -> 2051
    48 -> 4099
    49 -> 8195
    50 -> 16_387
    51 -> 32_771
    52 -> 65_539
    _ -> 3
  }
}

/// `ML_bits[code]` — extra bits to read for a match-length code.
pub fn ml_extra_bits(code: Int) -> Int {
  case code {
    n if n >= 0 && n <= 31 -> 0
    n if n >= 32 && n <= 35 -> 1
    n if n >= 36 && n <= 37 -> 2
    n if n >= 38 && n <= 39 -> 3
    40 -> 4
    41 -> 4
    42 -> 5
    43 -> 7
    44 -> 8
    45 -> 9
    46 -> 10
    47 -> 11
    48 -> 12
    49 -> 13
    50 -> 14
    51 -> 15
    52 -> 16
    _ -> 0
  }
}

/// Look up the symbol associated with the current state, read
/// `nb_bits` from the backward bitstream to compute the next state,
/// and return both.  Used by every zstd sequence decode step.
pub fn decode_state(
  table: dict.Dict(Int, StateEntry),
  state: Int,
  reader: BackwardReader,
) -> Result(#(Int, Int, BackwardReader), FseError) {
  let entry = case dict.get(table, state) {
    Ok(e) -> e
    Error(_) -> StateEntry(symbol: 0, nb_bits: 0, baseline: 0)
  }
  use #(extra, reader) <- result.try(read_backward_bits(reader, entry.nb_bits))
  Ok(#(entry.symbol, entry.baseline + extra, reader))
}
