//// Differential tests against independent implementations of the same
//// formats: OTP's zlib and zstd, `erlang:crc32` / `adler32` and `crypto` on the
//// Erlang target, Node's zlib and crypto on JavaScript. Random inputs mix
//// arbitrary bytes with runs and repeated phrases so the LZ77 match finder
//// and both Huffman modes are exercised.
////
//// - Everything packkit's DEFLATE, zlib and gzip encoders write, the
////   reference inflates to the original bytes.
//// - The reference decodes packkit's Zstandard frames too, on OTP 28 and
////   Node 22.15 or later. Older runtimes have no zstd and check only that
////   packkit reads its own frames.
//// - Everything the reference compresses, packkit decodes to the original.
//// - The checksums and hashes agree byte for byte.

import gleam/bit_array
import gleam/list
import metamon
import metamon/generator.{type Generator}
import packkit
import packkit/codec
import packkit/gzip
import packkit/internal/checksum
import packkit/internal/deflate
import packkit/internal/zlib
import packkit/property_config

@external(erlang, "packkit_reference_ffi", "zlib_compress")
@external(javascript, "./packkit_reference_ffi.mjs", "zlib_compress")
fn ref_zlib_compress(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "zlib_uncompress")
@external(javascript, "./packkit_reference_ffi.mjs", "zlib_uncompress")
fn ref_zlib_uncompress(hex: String) -> Result(String, Nil)

@external(erlang, "packkit_reference_ffi", "gzip")
@external(javascript, "./packkit_reference_ffi.mjs", "gzip")
fn ref_gzip(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "gunzip")
@external(javascript, "./packkit_reference_ffi.mjs", "gunzip")
fn ref_gunzip(hex: String) -> Result(String, Nil)

@external(erlang, "packkit_reference_ffi", "raw_deflate")
@external(javascript, "./packkit_reference_ffi.mjs", "raw_deflate")
fn ref_raw_deflate(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "raw_inflate")
@external(javascript, "./packkit_reference_ffi.mjs", "raw_inflate")
fn ref_raw_inflate(hex: String) -> Result(String, Nil)

@external(erlang, "packkit_reference_ffi", "has_zstd")
@external(javascript, "./packkit_reference_ffi.mjs", "has_zstd")
fn ref_has_zstd() -> Bool

@external(erlang, "packkit_reference_ffi", "zstd_compress")
@external(javascript, "./packkit_reference_ffi.mjs", "zstd_compress")
fn ref_zstd_compress(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "zstd_decompress")
@external(javascript, "./packkit_reference_ffi.mjs", "zstd_decompress")
fn ref_zstd_decompress(hex: String) -> Result(String, Nil)

@external(erlang, "packkit_reference_ffi", "crc32")
@external(javascript, "./packkit_reference_ffi.mjs", "crc32")
fn ref_crc32(hex: String) -> Int

@external(erlang, "packkit_reference_ffi", "adler32")
@external(javascript, "./packkit_reference_ffi.mjs", "adler32")
fn ref_adler32(hex: String) -> Int

@external(erlang, "packkit_reference_ffi", "sha256")
@external(javascript, "./packkit_reference_ffi.mjs", "sha256")
fn ref_sha256(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "sha1")
@external(javascript, "./packkit_reference_ffi.mjs", "sha1")
fn ref_sha1(hex: String) -> String

@external(erlang, "packkit_reference_ffi", "hmac_sha1")
@external(javascript, "./packkit_reference_ffi.mjs", "hmac_sha1")
fn ref_hmac_sha1(key: String, data: String) -> String

@external(erlang, "packkit_reference_ffi", "pbkdf2_hmac_sha1")
@external(javascript, "./packkit_reference_ffi.mjs", "pbkdf2_hmac_sha1")
fn ref_pbkdf2_hmac_sha1(
  password: String,
  salt: String,
  iterations: Int,
  length: Int,
) -> String

fn hex(bytes: BitArray) -> String {
  bit_array.base16_encode(bytes)
}

fn unhex(text: String) -> Result(BitArray, Nil) {
  bit_array.base16_decode(text)
}

/// Arbitrary bytes, runs of one byte and repeated phrases, concatenated.
fn payload_gen() -> Generator(BitArray) {
  generator.list_of(
    generator.frequency([
      #(3, generator.bit_array(bytes: generator.range(from: 0, to: 40))),
      #(
        2,
        generator.tuple2(
          generator.int(generator.range(from: 0, to: 255)),
          generator.int(generator.range(from: 1, to: 300)),
        )
          |> generator.map(fn(t) { repeat(<<t.0>>, t.1) }),
      ),
      #(
        2,
        generator.tuple2(
          generator.element_of([<<"abc":utf8>>, <<"hello, ":utf8>>, <<0, 255>>]),
          generator.int(generator.range(from: 1, to: 60)),
        )
          |> generator.map(fn(t) { repeat(t.0, t.1) }),
      ),
      // A random phrase repeated: match distances equal its length.
      #(
        2,
        generator.tuple2(
          generator.bit_array(bytes: generator.range(from: 1, to: 40)),
          generator.int(generator.range(from: 2, to: 8)),
        )
          |> generator.map(fn(t) { repeat(t.0, t.1) }),
      ),
      // A phrase, filler, the phrase again: one match at a distance anywhere
      // up to about 1.5 KiB, which reaches every distance code bucket
      // boundary below it.
      #(
        2,
        generator.tuple2(
          generator.bit_array(bytes: generator.range(from: 3, to: 24)),
          generator.bit_array(bytes: generator.range(from: 0, to: 1500)),
        )
          |> generator.map(fn(t) { bit_array.concat([t.0, t.1, t.0]) }),
      ),
    ]),
    length: generator.range(from: 0, to: 6),
  )
  |> generator.map(bit_array.concat)
}

fn repeat(piece: BitArray, times: Int) -> BitArray {
  list.repeat(piece, times) |> bit_array.concat
}

pub fn reference_inflates_packkit_deflate_test() -> Nil {
  metamon.forall_with(property_config.config(), payload_gen(), fn(data) {
    let assert Ok(fixed) = deflate.encode(bytes: data)
    let dynamic = deflate.encode_dynamic(bytes: data)
    assert ref_raw_inflate(hex(fixed)) == Ok(hex(data))
    assert ref_raw_inflate(hex(dynamic)) == Ok(hex(data))
  })
}

pub fn packkit_inflates_reference_deflate_test() -> Nil {
  metamon.forall_with(property_config.config(), payload_gen(), fn(data) {
    let assert Ok(stream) = unhex(ref_raw_deflate(hex(data)))
    assert packkit.decompress(stream, with: codec.Deflate) == Ok(data)
  })
}

pub fn zlib_matches_reference_both_ways_test() -> Nil {
  metamon.forall_with(property_config.config(), payload_gen(), fn(data) {
    let assert Ok(ours) = zlib.encode(bytes: data)
    let assert Ok(theirs) = unhex(ref_zlib_compress(hex(data)))
    assert ref_zlib_uncompress(hex(ours)) == Ok(hex(data))
    assert packkit.decompress(theirs, with: codec.Zlib) == Ok(data)
  })
}

pub fn gzip_matches_reference_both_ways_test() -> Nil {
  metamon.forall_with(property_config.config(), payload_gen(), fn(data) {
    let ours = gzip.encode_without_header(data)
    let assert Ok(theirs) = unhex(ref_gzip(hex(data)))
    assert ref_gunzip(hex(ours)) == Ok(hex(data))
    assert packkit.decompress(theirs, with: codec.Gzip) == Ok(data)
  })
}

/// Slices of one random phrase in random order: dozens of matches whose
/// lengths and offsets are spread over many codes.
fn slices_gen() -> Generator(BitArray) {
  generator.tuple2(
    generator.bit_array(bytes: generator.range(from: 64, to: 64)),
    generator.list_of(
      generator.tuple2(
        generator.int(generator.range(from: 0, to: 24)),
        generator.frequency([
          #(2, generator.element_of([3, 5, 8])),
          #(3, generator.int(generator.range(from: 3, to: 40))),
        ]),
      ),
      length: generator.range(from: 0, to: 80),
    ),
  )
  |> generator.map(fn(t) {
    let #(phrase, slices) = t
    let slices =
      list.map(slices, fn(slice) {
        let assert Ok(piece) = bit_array.slice(phrase, slice.0, slice.1)
        piece
      })
    bit_array.concat([phrase, ..slices])
  })
}

// Few shrink steps, so that a failure is reported before eunit's limit of 5
// seconds per test.
fn zstd_config(runs runs: Int) -> metamon.Config {
  metamon.Config(..property_config.config(), runs:, shrink_limit: 20)
}

fn check_zstd(data: BitArray) -> Nil {
  let assert Ok(ours) = packkit.compress(data, with: codec.Zstd)
  assert packkit.decompress(ours, with: codec.Zstd) == Ok(data)
  case ref_has_zstd() {
    False -> Nil
    True -> {
      assert ref_zstd_decompress(hex(ours)) == Ok(hex(data))
      let assert Ok(theirs) = unhex(ref_zstd_compress(hex(data)))
      assert packkit.decompress(theirs, with: codec.Zstd) == Ok(data)
    }
  }
}

pub fn zstd_matches_reference_both_ways_test() -> Nil {
  let data = generator.frequency([#(1, payload_gen()), #(1, slices_gen())])
  metamon.forall_with(zstd_config(runs: 100), data, check_zstd)
}

/// A first block that repeats a short phrase leaves its length as the
/// repeated offset for the block after it.
pub fn zstd_blocks_match_reference_both_ways_test() -> Nil {
  // The encoder cuts its input into blocks of 16383 bytes.
  let first_block =
    generator.bit_array(bytes: generator.range(from: 1, to: 9))
    |> generator.map(fn(phrase) {
      let assert Ok(block) =
        repeat(phrase, 16_383) |> bit_array.slice(at: 0, take: 16_383)
      block
    })
  let data =
    generator.tuple2(
      first_block,
      generator.frequency([#(1, payload_gen()), #(1, slices_gen())]),
    )
    |> generator.map(fn(t) { bit_array.append(t.0, t.1) })
  metamon.forall_with(zstd_config(runs: 20), data, check_zstd)
}

pub fn checksums_match_reference_test() -> Nil {
  metamon.forall_with(property_config.config(), payload_gen(), fn(data) {
    assert checksum.crc32(data: data) == ref_crc32(hex(data))
    assert checksum.adler32(data: data) == ref_adler32(hex(data))
    assert hex(checksum.sha256(data: data)) == ref_sha256(hex(data))
    assert hex(checksum.sha1(data: data)) == ref_sha1(hex(data))
  })
}

pub fn incremental_checksums_match_one_shot_test() -> Nil {
  metamon.forall_with(
    property_config.config(),
    generator.tuple2(payload_gen(), payload_gen()),
    fn(pair) {
      let #(a, b) = pair
      let whole = bit_array.append(a, b)
      assert checksum.sha256_finalize(
          state: checksum.sha256_init()
          |> checksum.sha256_update(data: a)
          |> checksum.sha256_update(data: b),
        )
        == checksum.sha256(data: whole)
    },
  )
}

pub fn hmac_and_pbkdf2_match_reference_test() -> Nil {
  metamon.forall_with(
    property_config.config(),
    generator.tuple3(
      generator.bit_array(bytes: generator.range(from: 0, to: 80)),
      generator.bit_array(bytes: generator.range(from: 0, to: 40)),
      generator.tuple2(
        generator.int(generator.range(from: 1, to: 3)),
        generator.int(generator.range(from: 1, to: 50)),
      ),
    ),
    fn(input) {
      let #(key, data, #(iterations, length)) = input
      assert hex(checksum.hmac_sha1(key: key, data: data))
        == ref_hmac_sha1(hex(key), hex(data))
      assert hex(checksum.pbkdf2_hmac_sha1(
          password: key,
          salt: data,
          iterations: iterations,
          dk_len: length,
        ))
        == ref_pbkdf2_hmac_sha1(hex(key), hex(data), iterations, length)
    },
  )
}

/// Bytes that never repeat a 3-byte sequence within `n`, so the only match
/// the encoder can take is the one the test plants.
fn filler(n: Int) -> BitArray {
  filler_loop(n, 0, [])
}

fn filler_loop(n: Int, i: Int, acc: List(Int)) -> BitArray {
  case i >= n {
    True -> acc |> list.reverse |> list.map(fn(b) { <<b>> }) |> bit_array.concat
    False -> filler_loop(n, i + 1, [{ i * 7 + i / 251 * 3 } % 251, ..acc])
  }
}

/// Boundary values of RFC 1951's distance and length codes: a phrase is
/// repeated at the first and last distance of every distance bucket, and
/// matches of every length 3-258 are planted, so an off-by-one bucket
/// choice produces a stream the reference cannot inflate to the input.
pub fn deflate_handles_every_distance_and_length_code_boundary_test() -> Nil {
  let phrase = <<0xFB, 0xFC, 0xFD, 0xFE>>
  let distances = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 17, 32, 33, 64, 65, 128, 129, 256, 257, 512,
    513, 1024, 1025, 2048, 2049, 4096, 4097, 8192, 8193, 16_384, 16_385, 24_576,
    24_577, 32_768,
  ]
  let at_distances =
    list.map(distances, fn(d) {
      case d < 4 {
        True -> repeat(<<0xFB>>, d + 8)
        False -> bit_array.concat([phrase, filler(d - 4), phrase])
      }
    })
  let at_lengths =
    int_range(3, 258)
    |> list.map(fn(len) {
      let piece = filler(len)
      bit_array.concat([piece, <<0xFF>>, piece])
    })
  list.each(list.append(at_distances, at_lengths), fn(data) {
    let assert Ok(fixed) = deflate.encode(bytes: data)
    let dynamic = deflate.encode_dynamic(bytes: data)
    let assert Ok(theirs) = unhex(ref_raw_deflate(hex(data)))
    assert ref_raw_inflate(hex(fixed)) == Ok(hex(data))
    assert ref_raw_inflate(hex(dynamic)) == Ok(hex(data))
    assert packkit.decompress(theirs, with: codec.Deflate) == Ok(data)
  })
}

fn int_range(from: Int, to: Int) -> List(Int) {
  case from > to {
    True -> []
    False -> [from, ..int_range(from + 1, to)]
  }
}
