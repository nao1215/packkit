//// Small builders that keep the archive and codec tests short.

import gleam/list
import gleam/option.{None, Some}
import packkit/archive.{type Archive, type Entry, Archive, Entry}

pub type Kind {
  File
  Directory
  Symlink
  Hardlink
}

pub fn kind(entry: Entry) -> Kind {
  case entry.kind {
    archive.File(_) -> File
    archive.Directory -> Directory
    archive.Symlink(_) -> Symlink
    archive.Hardlink(_) -> Hardlink
  }
}

pub fn new(format: archive.ArchiveFormat) -> Archive {
  Archive(format:, entries: [], comment: None)
}

pub fn add(archive: Archive, entry entry: Entry) -> Archive {
  Archive(..archive, entries: list.append(archive.entries, [entry]))
}

pub fn with_comment(archive: Archive, comment comment: String) -> Archive {
  Archive(..archive, comment: Some(comment))
}

pub fn file(path path: String, body body: BitArray) -> Entry {
  archive.new_entry(path:, kind: archive.File(body))
}

pub fn directory(path path: String) -> Entry {
  archive.new_entry(path:, kind: archive.Directory)
}

pub fn symlink(path path: String, target target: String) -> Entry {
  archive.new_entry(path:, kind: archive.Symlink(target))
}

pub fn hardlink(path path: String, target target: String) -> Entry {
  archive.new_entry(path:, kind: archive.Hardlink(target))
}

pub fn add_file(
  archive: Archive,
  path path: String,
  body body: BitArray,
) -> Archive {
  add(archive, entry: file(path:, body:))
}

pub fn add_directory(archive: Archive, path path: String) -> Archive {
  add(archive, entry: directory(path:))
}

pub fn add_symlink(
  archive: Archive,
  path path: String,
  target target: String,
) -> Archive {
  add(archive, entry: symlink(path:, target:))
}

pub fn add_hardlink(
  archive: Archive,
  path path: String,
  target target: String,
) -> Archive {
  add(archive, entry: hardlink(path:, target:))
}

pub fn with_mode(entry: Entry, mode mode: Int) -> Entry {
  Entry(..entry, mode:)
}

pub fn with_owner(
  entry: Entry,
  user_id user_id: Int,
  group_id group_id: Int,
) -> Entry {
  Entry(..entry, user_id:, group_id:)
}

pub fn with_modified_at(entry: Entry, unix_seconds modified_at: Int) -> Entry {
  Entry(..entry, modified_at:)
}

/// `count` words drawn from six in an order fixed by `seed`: text with
/// hundreds of short matches of a few lengths and offsets.
pub fn words(seed seed: Int, count count: Int) -> BitArray {
  words_loop(seed, count, <<>>)
}

fn words_loop(seed: Int, count: Int, acc: BitArray) -> BitArray {
  case count {
    0 -> acc
    _ -> {
      // Park-Miller: the product stays below 2^53, so the JavaScript
      // target draws the same words as Erlang.
      let seed = seed * 16_807 % 2_147_483_647
      let word = case seed % 6 {
        0 -> "alpha "
        1 -> "beta "
        2 -> "gamma "
        3 -> "delta "
        4 -> "epsilon "
        _ -> "zeta "
      }
      words_loop(seed, count - 1, <<acc:bits, word:utf8>>)
    }
  }
}

/// `count` bytes from 0 up to but not including `alphabet`, which is 5 or
/// 13, in an order that repeats no string of three bytes within the first
/// `alphabet`^3 - 1. Only an entropy code makes them smaller.
pub fn no_matches(alphabet alphabet: Int, count count: Int) -> BitArray {
  no_matches_loop(alphabet, count, #(0, 0, 1), <<>>)
}

// A linear recurrence with the longest possible period.
fn no_matches_loop(
  alphabet: Int,
  count: Int,
  last: #(Int, Int, Int),
  acc: BitArray,
) -> BitArray {
  case count {
    0 -> acc
    _ -> {
      let #(a, b, c) = last
      let next = { 2 * a + c } % alphabet
      no_matches_loop(alphabet, count - 1, #(b, c, next), <<acc:bits, next>>)
    }
  }
}
