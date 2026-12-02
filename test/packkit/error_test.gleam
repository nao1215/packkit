import gleam/list
import gleeunit/should
import packkit
import packkit/archive
import packkit/codec
import packkit/gzip
import packkit/limit

pub fn codec_error_to_string_test() -> Nil {
  codec.error_to_string(codec.InvalidData(message: "truncated"))
  |> should.equal("codec: invalid data: truncated")
  codec.error_to_string(codec.LimitExceeded(
    limit: "max_input_bytes",
    actual: 999,
  ))
  |> should.equal("codec: limit max_input_bytes exceeded (actual 999)")
  codec.error_to_string(codec.DictionaryRequired)
  |> should.equal("codec: the stream needs a preset dictionary")
}

pub fn archive_error_to_string_nests_codec_error_test() -> Nil {
  archive.error_to_string(archive.CodecFailed(
    step: "decode",
    cause: codec.InvalidData(message: "truncated lzma2 stream"),
  ))
  |> should.equal(
    "archive: decode failed: codec: invalid data: truncated lzma2 stream",
  )
}

pub fn archive_error_to_string_format_mismatch_test() -> Nil {
  archive.error_to_string(archive.FormatMismatch(
    archive: archive.Zip,
    requested: archive.Tar,
  ))
  |> should.equal("archive: the archive is zip but tar was requested")
}

pub fn archive_error_to_string_comment_unsupported_test() -> Nil {
  archive.error_to_string(archive.CommentUnsupported(format: archive.Tar))
  |> should.equal("archive: tar cannot store an archive comment")
}

// Empty input is InvalidData with each format's own truncation message,
// as in 0.5.x. 0.6.0 returned a separate EmptyInput error, which broke
// callers that matched every CodecError variant.
pub fn empty_input_is_invalid_data_with_the_format_message_test() -> Nil {
  [
    #(codec.Deflate, "truncated deflate bit stream"),
    #(codec.Zlib, "zlib: input too short for header"),
    #(codec.Gzip, "gzip header truncated"),
    #(codec.Lz4, "lz4: frame header truncated"),
    #(codec.Snappy, "snappy: missing stream identifier"),
    #(codec.Bzip2, "invalid bzip2 stream header"),
    #(codec.Lzw, "lzw stream missing 1F 9D magic"),
    #(codec.Xz, "invalid xz stream header"),
    #(codec.Zstd, "missing zstd frame magic"),
    #(codec.Brotli, "truncated brotli bit stream"),
  ]
  |> list.each(fn(pair) {
    let #(with, message) = pair
    assert packkit.decompress(<<>>, with:) == Error(codec.InvalidData(message:))
  })
  assert packkit.decompress(<<>>, with: codec.Identity) == Ok(<<>>)
  assert gzip.decode(<<>>, limits: limit.default())
    == Error(codec.InvalidData(message: "gzip header truncated"))
}
