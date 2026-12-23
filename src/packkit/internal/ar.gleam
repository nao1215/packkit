//// Unix `ar` archive encoder and decoder.
////
//// The encoder emits the BSD long-name variant (`#1/N`) so it can
//// carry archive entries whose paths exceed 16 bytes or contain
//// spaces.  The decoder additionally accepts the GNU long-name
//// variant (a leading `//` string-table member plus `/<offset>`
//// references in entry headers), which is the form produced by
//// `binutils` ar and present in nearly every `.deb` / `.a` on
//// Linux.  GNU symbol-table members (named `/`) are skipped
//// transparently so they do not show up as user-visible entries.
////
//// Only regular file entries are supported - `ar` does not represent
//// directories or symbolic links.

import gleam/bit_array
import gleam/bool
import gleam/int
import gleam/list
import gleam/option
import gleam/result
import gleam/string
import packkit/archive
import packkit/internal/bytes
import packkit/internal/entry
import packkit/limit

const magic: String = "!<arch>\n"

const header_size: Int = 60

const end_marker_byte: Int = 0x60

const newline: Int = 0x0A

/// Encode the logical archive to an `ar` byte stream.
pub fn encode(
  archive archive_value: archive.Archive,
) -> Result(BitArray, archive.ArchiveError) {
  use _ <- result.try(entry.reject_comment(archive_value))
  archive_value.entries
  |> list.try_map(encode_entry)
  |> result.map(fn(records) {
    [bit_array.from_string(magic), bit_array.concat(records)]
    |> bit_array.concat
  })
}

/// Decode an `ar` byte stream using explicit limits.
pub fn decode_with_limits(
  bytes bytes: BitArray,
  limits limits: limit.Limits,
) -> Result(archive.Archive, archive.ArchiveError) {
  use _ <- result.try(entry.check_input(bytes, limits))

  case bytes {
    <<"!<arch>\n":utf8, members:bytes>> ->
      decode_loop(members, [], 0, option.None, limits)
      |> result.try(entry.finish(_, archive.Ar, limits))
    _ -> Error(archive.InvalidData(message: "missing !<arch> magic"))
  }
}

fn decode_loop(
  bytes: BitArray,
  acc: List(archive.Entry),
  count: Int,
  string_table: option.Option(BitArray),
  limits: limit.Limits,
) -> Result(List(archive.Entry), archive.ArchiveError) {
  // Gleam 1.14 on JavaScript cannot use a module constant as a segment
  // size, so it is bound to a local first.
  let header_length = header_size
  case bytes {
    <<>> -> Ok(acc)
    <<header_bits:bytes-size(header_length), after_header:bytes>> -> {
      use record <- result.try(parse_header(header_bits))
      // `parse_header` keeps `name_extension` between 0 and `size`.
      let name_size = record.name_extension
      let payload_size = record.size - name_size
      use #(name_bits, payload, remaining) <- result.try(case after_header {
        <<
          name_bits:bytes-size(name_size),
          payload:bytes-size(payload_size),
          remaining:bytes,
        >> -> Ok(#(name_bits, payload, skip_padding(record.size, remaining)))
        _ -> Error(archive.InvalidData(message: "ar entry truncated"))
      })
      case record.special {
        SymbolTable -> decode_loop(remaining, acc, count, string_table, limits)
        StringTable ->
          decode_loop(remaining, acc, count, option.Some(payload), limits)
        RegularEntry -> {
          use _ <- result.try(entry.check_member_limit(count + 1, limits))
          use name <- result.try(resolve_entry_name(
            record,
            name_bits,
            string_table,
          ))
          use <- bool.guard(
            when: bytes.utf8_size(name) > limits.max_entry_name_bytes,
            return: Error(archive.LimitExceeded(
              limit: "max_entry_name_bytes",
              actual: bytes.utf8_size(name),
            )),
          )
          use base_entry <- result.try(
            entry.file_checked(path: name, body: payload)
            |> result.map_error(entry.to_archive_error(_, name)),
          )
          let depth = entry.depth(base_entry.path)
          use <- bool.guard(
            when: depth > limits.max_entry_depth,
            return: Error(archive.LimitExceeded(
              limit: "max_entry_depth",
              actual: depth,
            )),
          )
          let entry_value =
            archive.Entry(
              ..base_entry,
              mode: record.mode,
              user_id: record.uid,
              group_id: record.gid,
              modified_at: record.mtime,
            )
          decode_loop(
            remaining,
            [entry_value, ..acc],
            count + 1,
            string_table,
            limits,
          )
        }
      }
    }
    _ -> Error(archive.InvalidData(message: "ar entry header truncated"))
  }
}

// Members start on an even offset, so an odd-sized member is followed by
// one padding byte. The last member may omit it.
fn skip_padding(size: Int, bytes: BitArray) -> BitArray {
  case size % 2, bytes {
    1, <<_, rest:bytes>> -> rest
    _, _ -> bytes
  }
}

fn resolve_entry_name(
  record: ParsedRecord,
  name_bits: BitArray,
  string_table: option.Option(BitArray),
) -> Result(String, archive.ArchiveError) {
  case record.name_extension, record.gnu_offset {
    // BSD long name lives in the bytes immediately after the header.
    n, _ if n > 0 -> bytes_to_string(bytes.strip_trailing_nul(name_bits))
    // GNU long name reference (`/<offset>`).
    _, option.Some(offset) ->
      case string_table {
        option.None ->
          Error(archive.InvalidData(
            message: "ar entry references missing GNU string table",
          ))
        option.Some(table) -> gnu_string_at(table, offset)
      }
    _, option.None -> Ok(record.header_name)
  }
}

fn gnu_string_at(
  table: BitArray,
  offset: Int,
) -> Result(String, archive.ArchiveError) {
  let out_of_range =
    Error(archive.InvalidData(
      message: "ar GNU string table offset out of range",
    ))
  use <- bool.guard(
    when: offset < 0 || offset >= bit_array.byte_size(table),
    return: out_of_range,
  )
  case table {
    <<_:bytes-size(offset), tail:bytes>> ->
      bytes_to_string(take_gnu_name(tail, <<>>))
    _ -> out_of_range
  }
}

// GNU writes "<name>/\n"; some toolchains write "<name>\0".
fn take_gnu_name(bytes: BitArray, acc: BitArray) -> BitArray {
  case bytes {
    <<0x2F, _:bytes>> | <<0x00, _:bytes>> | <<0x0A, _:bytes>> -> acc
    <<byte, rest:bytes>> -> take_gnu_name(rest, <<acc:bits, byte>>)
    _ -> acc
  }
}

type SpecialKind {
  RegularEntry
  SymbolTable
  StringTable
}

type ParsedRecord {
  ParsedRecord(
    header_name: String,
    name_extension: Int,
    gnu_offset: option.Option(Int),
    special: SpecialKind,
    mtime: Int,
    uid: Int,
    gid: Int,
    mode: Int,
    size: Int,
  )
}

fn parse_header(block: BitArray) -> Result(ParsedRecord, archive.ArchiveError) {
  use raw_name_bits <- result.try(slice_or_error(block, 0, 16))
  use raw_name <- result.try(bytes_to_string(raw_name_bits))
  let trimmed_name = string.trim_end(raw_name)

  let decimal = fn(offset, width) {
    read_number_field(block, offset, width, int.parse, "decimal")
  }
  use mtime <- result.try(decimal(16, 12))
  use uid <- result.try(decimal(28, 6))
  use gid <- result.try(decimal(34, 6))
  use mode <- result.try(read_number_field(
    block,
    40,
    8,
    int.base_parse(_, 8),
    "octal",
  ))
  use size <- result.try(decimal(48, 10))
  use ending_bits <- result.try(slice_or_error(block, 58, 2))
  use <- bool.guard(
    when: ending_bits != <<end_marker_byte, newline>>,
    return: Error(archive.InvalidData(message: "ar header marker missing")),
  )

  let record =
    ParsedRecord(
      header_name: "",
      name_extension: 0,
      gnu_offset: option.None,
      special: RegularEntry,
      mtime:,
      uid:,
      gid:,
      mode:,
      size:,
    )
  case trimmed_name {
    "/" | "/SYM64/" -> Ok(ParsedRecord(..record, special: SymbolTable))
    "//" | "ARFILENAMES/" -> Ok(ParsedRecord(..record, special: StringTable))
    "#1/" <> length ->
      case int.parse(length) {
        Ok(length) if length >= 0 && length <= size ->
          Ok(ParsedRecord(..record, name_extension: length))
        _ ->
          Error(archive.InvalidData(
            message: "invalid BSD long name length in ar header",
          ))
      }
    "/" <> offset ->
      case int.parse(offset) {
        Ok(offset) ->
          Ok(ParsedRecord(..record, gnu_offset: option.Some(offset)))
        Error(_) ->
          Error(archive.InvalidData(
            message: "invalid GNU long name offset in ar header",
          ))
      }
    name ->
      Ok(ParsedRecord(..record, header_name: entry.strip_trailing_slash(name)))
  }
}

fn encode_entry(
  value: archive.Entry,
) -> Result(BitArray, archive.ArchiveError) {
  use body <- result.try(case value.kind {
    archive.File(body) -> Ok(body)
    archive.Directory | archive.Symlink(_) | archive.Hardlink(_) ->
      Error(archive.EntryRejected(
        path: value.path,
        reason: "ar only supports regular file entries",
      ))
  })

  let path = value.path
  let body_size = bit_array.byte_size(body)

  let name_bytes = bit_array.from_string(path)
  let name_size = bit_array.byte_size(name_bytes)
  let needs_long_name =
    name_size > 16 || string.contains(path, " ") || string.contains(path, "/")

  let #(name_field, name_extension_bytes, total_size) = case needs_long_name {
    True -> {
      let extension_size = name_size
      let label = "#1/" <> int.to_string(extension_size)
      #(text_field(label, 16), name_bytes, body_size + extension_size)
    }
    False -> #(text_field(path, 16), <<>>, body_size)
  }

  use mtime_field <- result.try(number_field(value.modified_at, 10, 12, "mtime"))
  use uid_field <- result.try(number_field(value.user_id, 10, 6, "uid"))
  use gid_field <- result.try(number_field(value.group_id, 10, 6, "gid"))
  use mode_field <- result.try(number_field(value.mode, 8, 8, "mode"))
  use size_field <- result.try(number_field(total_size, 10, 10, "size"))

  let header =
    bit_array.concat([
      name_field,
      mtime_field,
      uid_field,
      gid_field,
      mode_field,
      size_field,
      <<end_marker_byte, newline>>,
    ])

  let combined = bit_array.concat([header, name_extension_bytes, body])
  let padded = case total_size % 2 {
    0 -> combined
    _ -> bit_array.concat([combined, <<newline>>])
  }

  Ok(padded)
}

fn text_field(value: String, width: Int) -> BitArray {
  let bytes = bit_array.from_string(value)
  bytes.pad_end(bytes, width, 0x20)
}

// Writes `value` in `base` 10 or 8, padded with spaces to `width`.
fn number_field(
  value: Int,
  base: Int,
  width: Int,
  field: String,
) -> Result(BitArray, archive.ArchiveError) {
  let digits = case base {
    8 -> int.to_base8(value)
    _ -> int.to_string(value)
  }
  case value < 0 || bytes.utf8_size(digits) > width {
    True ->
      Error(archive.FieldOverflow(
        field: "ar " <> field,
        value: value,
        max: pow_int(base, width) - 1,
      ))
    False -> Ok(text_field(digits, width))
  }
}

fn pow_int(base: Int, exponent: Int) -> Int {
  pow_int_loop(base, exponent, 1)
}

fn pow_int_loop(base: Int, exponent: Int, acc: Int) -> Int {
  case exponent {
    0 -> acc
    _ -> pow_int_loop(base, exponent - 1, acc * base)
  }
}

// Reads a space-padded number. An empty field is 0.
fn read_number_field(
  block: BitArray,
  offset: Int,
  width: Int,
  parse: fn(String) -> Result(Int, Nil),
  kind: String,
) -> Result(Int, archive.ArchiveError) {
  use slice <- result.try(slice_or_error(block, offset, width))
  use raw <- result.try(bytes_to_string(slice))
  case string.trim(raw) {
    "" -> Ok(0)
    digits ->
      case parse(digits) {
        Ok(value) if value >= 0 -> Ok(value)
        _ ->
          Error(archive.InvalidData(message: "invalid " <> kind <> " ar field"))
      }
  }
}

fn slice_or_error(
  block: BitArray,
  offset: Int,
  width: Int,
) -> Result(BitArray, archive.ArchiveError) {
  bytes.slice(block, offset, width)
  |> result.replace_error(archive.InvalidData(
    message: "ar header field out of bounds",
  ))
}

fn bytes_to_string(bytes: BitArray) -> Result(String, archive.ArchiveError) {
  case bit_array.to_string(bytes) {
    Ok(value) -> Ok(value)
    Error(_) ->
      Error(archive.InvalidData(message: "non-UTF-8 ar header string"))
  }
}
