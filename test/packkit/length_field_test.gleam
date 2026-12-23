//// Hand-made headers whose length fields are negative, larger than the
//// input or inconsistent with each other. Each reader must return
//// `InvalidData` without panicking or looping.

import gleam/bit_array
import gleam/int
import gleam/list
import gleam/string
import gleeunit/should
import packkit
import packkit/archive
import packkit/codec

fn field(text: String, width: Int) -> BitArray {
  bit_array.from_string(string.pad_end(text, to: width, with: " "))
}

fn ar_member(name: String, size: String, payload: BitArray) -> BitArray {
  <<
    field(name, 16):bits,
    field("0", 12):bits,
    field("0", 6):bits,
    field("0", 6):bits,
    field("644", 8):bits,
    field(size, 10):bits,
    "`\n",
    payload:bits,
  >>
}

fn read_ar(members: BitArray) -> Result(archive.Archive, archive.ArchiveError) {
  packkit.read(<<"!<arch>\n", members:bits>>, format: archive.Ar)
}

fn is_invalid(result: Result(a, archive.ArchiveError)) -> Bool {
  case result {
    Error(archive.InvalidData(_)) -> True
    _ -> False
  }
}

pub fn ar_negative_symbol_table_size_is_invalid_test() -> Nil {
  // A size of -60 makes the member zero bytes long, so a reader that
  // trusts it never moves forward.
  assert is_invalid(read_ar(ar_member("/", "-60", <<>>)))
}

pub fn ar_negative_member_size_is_invalid_test() -> Nil {
  assert is_invalid(read_ar(ar_member("a.txt", "-1", <<"x">>)))
}

pub fn ar_bsd_name_longer_than_member_is_invalid_test() -> Nil {
  // The name takes 20 bytes but the whole member is 5 bytes.
  let name = <<"abcdefghijklmnopqrst">>
  assert is_invalid(read_ar(ar_member("#1/20", "5", name)))
}

pub fn ar_negative_bsd_name_length_is_invalid_test() -> Nil {
  assert read_ar(ar_member("#1/-5", "5", <<"hello">>))
    == Error(archive.InvalidData(
      message: "invalid BSD long name length in ar header",
    ))
}

pub fn ar_bsd_name_can_take_the_whole_member_test() -> Nil {
  let assert Ok(decoded) = read_ar(ar_member("#1/4", "4", <<"name">>))
  let assert [entry] = decoded.entries
  assert entry.path == "name"
  assert entry.kind == archive.File(<<>>)
}

pub fn ar_empty_bsd_name_is_rejected_as_a_path_test() -> Nil {
  assert read_ar(ar_member("#1/0", "4", <<"body">>))
    == Error(archive.EntryRejected(path: "", reason: "empty path"))
}

pub fn ar_negative_gnu_name_offset_is_invalid_test() -> Nil {
  let table = ar_member("//", "6", <<"a.txt/">>)
  assert is_invalid(
    read_ar(<<table:bits, ar_member("/-1", "1", <<"x">>):bits>>),
  )
}

fn hex8(value: Int) -> BitArray {
  bit_array.from_string(string.pad_start(int.to_base16(value), to: 8, with: "0"))
}

fn cpio_header(mode: Int, filesize: Int, namesize: Int) -> BitArray {
  <<
    "070701",
    hex8(0):bits,
    hex8(mode):bits,
    hex8(0):bits,
    hex8(0):bits,
    hex8(1):bits,
    hex8(0):bits,
    hex8(filesize):bits,
    hex8(0):bits,
    hex8(0):bits,
    hex8(0):bits,
    hex8(0):bits,
    hex8(namesize):bits,
    hex8(0):bits,
  >>
}

pub fn cpio_name_size_past_the_input_is_invalid_test() -> Nil {
  let bytes = <<cpio_header(0o100644, 0, 0xFFFFFFFF):bits, "a.txt", 0>>
  assert is_invalid(packkit.read(bytes, format: archive.Cpio))
}

pub fn cpio_body_without_padding_or_trailer_is_invalid_test() -> Nil {
  // 110-byte header plus "a.txt\0" is 116 bytes, already aligned; the
  // one-byte body needs three bytes of padding that are missing.
  let bytes = <<cpio_header(0o100644, 1, 6):bits, "a.txt", 0, "x">>
  assert is_invalid(packkit.read(bytes, format: archive.Cpio))
}

pub fn cpio_body_size_past_the_input_is_invalid_test() -> Nil {
  let bytes = <<cpio_header(0o100644, 0xFFFFFFFF, 6):bits, "a.txt", 0, "x">>
  assert is_invalid(packkit.read(bytes, format: archive.Cpio))
}

fn tar_header(name: String, typeflag: Int, size: Int) -> BitArray {
  let size_field =
    bit_array.from_string(string.pad_start(
      int.to_base8(size),
      to: 11,
      with: "0",
    ))
  let before = <<
    { bit_array.from_string(name) |> pad(100) }:bits,
    "0000644",
    0,
    "0000000",
    0,
    "0000000",
    0,
    size_field:bits,
    0,
    "00000000000",
    0,
  >>
  let after = <<
    typeflag,
    pad(<<>>, 100):bits,
    "ustar",
    0,
    "00",
    pad(<<>>, 247):bits,
  >>
  let sum = byte_sum(<<before:bits, "        ", after:bits>>, 0)
  let checksum =
    bit_array.from_string(string.pad_start(int.to_base8(sum), to: 6, with: "0"))
  <<before:bits, checksum:bits, 0, " ", after:bits>>
}

fn pad(bytes: BitArray, width: Int) -> BitArray {
  <<
    bytes:bits,
    { string.repeat("\u{0}", width - bit_array.byte_size(bytes)) }:utf8,
  >>
}

fn byte_sum(bytes: BitArray, acc: Int) -> Int {
  case bytes {
    <<byte, rest:bytes>> -> byte_sum(rest, acc + byte)
    _ -> acc
  }
}

fn tar_body(body: BitArray) -> BitArray {
  let size = bit_array.byte_size(body)
  pad(body, { size + 511 } / 512 * 512)
}

pub fn tar_pax_path_counts_bytes_not_characters_test() -> Nil {
  // "16 path=日.txt\n" is 16 bytes but only 14 characters.
  let record = <<"16 path=日.txt\n":utf8>>
  assert bit_array.byte_size(record) == 16
  let bytes = <<
    tar_header("pax", 0x78, 16):bits,
    tar_body(record):bits,
    tar_header("short.txt", 0x30, 2):bits,
    tar_body(<<"hi">>):bits,
    pad(<<>>, 1024):bits,
  >>
  let assert Ok(read) = packkit.read(bytes, format: archive.Tar)
  assert list.map(read.entries, fn(e) { e.path }) == ["日.txt"]
}

pub fn tar_size_past_the_input_is_invalid_test() -> Nil {
  let bytes = <<tar_header("a.txt", 0x30, 0o77777777777):bits, "x">>
  assert is_invalid(packkit.read(bytes, format: archive.Tar))
}

pub fn tar_long_name_size_past_the_input_is_invalid_test() -> Nil {
  let bytes = <<tar_header("././@LongLink", 0x4C, 0o77777777777):bits, "x">>
  assert is_invalid(packkit.read(bytes, format: archive.Tar))
}

// DEFLATE, RFC 1951 section 3.2.7. A dynamic block declares 257 literal
// and 1 distance code lengths. The code-length alphabet has two one-bit
// codes, 0 for length 1 and 1 for the repeat symbol under test, and the
// last repeat runs past the 258 lengths the header declared.

const code_length_order = [
  16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
]

fn overrunning_block(
  symbol: Int,
  extra_bits: Int,
  extras: List(Int),
) -> BitArray {
  let header = [#(1, 1), #(2, 2), #(0, 5), #(0, 5), #(15, 4)]
  let code_lengths =
    list.map(code_length_order, fn(code) {
      case code == 1 || code == symbol {
        True -> #(1, 3)
        False -> #(0, 3)
      }
    })
  let runs =
    list.flat_map(extras, fn(extra) { [#(1, 1), #(extra, extra_bits)] })
  let fields = list.flatten([header, code_lengths, [#(0, 1)], runs])
  <<lsb_first(fields, 0, 0, <<>>):bits, 0, 0, 0, 0>>
}

/// Packs `#(value, width)` fields least significant bit first, the order
/// DEFLATE reads them in.
fn lsb_first(
  fields: List(#(Int, Int)),
  byte: Int,
  filled: Int,
  acc: BitArray,
) -> BitArray {
  case fields, filled {
    _, 8 -> lsb_first(fields, 0, 0, <<acc:bits, byte>>)
    [], 0 -> acc
    [], _ -> <<acc:bits, byte>>
    [#(_, 0), ..rest], _ -> lsb_first(rest, byte, filled, acc)
    [#(value, width), ..rest], _ -> {
      let bit = int.bitwise_and(value, 1)
      lsb_first(
        [#(int.bitwise_shift_right(value, 1), width - 1), ..rest],
        int.bitwise_or(byte, int.bitwise_shift_left(bit, filled)),
        filled + 1,
        acc,
      )
    }
  }
}

pub fn deflate_repeat_past_the_declared_lengths_is_invalid_test() -> Nil {
  // 1 + 42 * 6 = 253 lengths, then 6 more.
  overrunning_block(16, 2, list.repeat(3, times: 43))
  |> packkit.decompress(with: codec.Deflate)
  |> should.equal(
    Error(codec.InvalidData(message: "code-length run exceeds declared total")),
  )
}

pub fn deflate_zero_run_past_the_declared_lengths_is_invalid_test() -> Nil {
  // 1 + 25 * 10 = 251 lengths, then 10 more.
  overrunning_block(17, 3, list.repeat(7, times: 26))
  |> packkit.decompress(with: codec.Deflate)
  |> should.equal(
    Error(codec.InvalidData(message: "zero-run symbol exceeds declared total")),
  )
}

pub fn deflate_long_zero_run_past_the_declared_lengths_is_invalid_test() -> Nil {
  // 1 + 138 = 139 lengths, then 138 more.
  overrunning_block(18, 7, [127, 127])
  |> packkit.decompress(with: codec.Deflate)
  |> should.equal(
    Error(codec.InvalidData(message: "long zero-run exceeds declared total")),
  )
}

pub fn bzip2_selector_past_the_tables_is_invalid_test() -> Nil {
  // One used byte, 2 tables, 1 selector, and a selector that asks for the
  // third table.
  let stream = <<
    "BZh9":utf8,
    0x314159265359:size(48),
    0:size(32),
    0:size(1),
    0:size(24),
    0x8000:size(16),
    0x8000:size(16),
    2:size(3),
    1:size(15),
    0b110:size(3),
    0:size(58),
  >>
  assert packkit.decompress(stream, with: codec.Bzip2)
    == Error(codec.InvalidData(message: "bzip2 selector out of range"))
}
