%% Reference implementations for test/packkit_reference_differential_test.gleam:
%% OTP's zlib, zstd (OTP 28 and later), erlang:crc32 / adler32 and crypto. Bytes cross the boundary
%% as upper-case hex strings so the JavaScript side does not depend on the
%% runtime representation of Gleam bit arrays.
-module(packkit_reference_ffi).
-export([zlib_compress/1, zlib_uncompress/1, gzip/1, gunzip/1,
         raw_deflate/1, raw_inflate/1, crc32/1, adler32/1, sha256/1,
         sha1/1, hmac_sha1/2, pbkdf2_hmac_sha1/4,
         has_zstd/0, zstd_compress/1, zstd_decompress/1]).

hex(B) -> binary:encode_hex(B).
unhex(H) -> binary:decode_hex(H).

guard(F) ->
    try {ok, hex(F())}
    catch _:_ -> {error, nil}
    end.

zlib_compress(H) -> hex(zlib:compress(unhex(H))).
zlib_uncompress(H) -> guard(fun() -> zlib:uncompress(unhex(H)) end).
gzip(H) -> hex(zlib:gzip(unhex(H))).
gunzip(H) -> guard(fun() -> zlib:gunzip(unhex(H)) end).
raw_deflate(H) -> hex(zlib:zip(unhex(H))).
raw_inflate(H) -> guard(fun() -> zlib:unzip(unhex(H)) end).
crc32(H) -> erlang:crc32(unhex(H)).
adler32(H) -> erlang:adler32(unhex(H)).
sha256(H) -> hex(crypto:hash(sha256, unhex(H))).
sha1(H) -> hex(crypto:hash(sha, unhex(H))).
hmac_sha1(K, D) -> hex(crypto:mac(hmac, sha, unhex(K), unhex(D))).
pbkdf2_hmac_sha1(P, S, Iter, Len) ->
    hex(crypto:pbkdf2_hmac(sha, unhex(P), unhex(S), Iter, Len)).
has_zstd() -> code:ensure_loaded(zstd) =:= {module, zstd}.
zstd_compress(H) -> hex(iolist_to_binary(zstd:compress(unhex(H)))).
zstd_decompress(H) ->
    guard(fun() -> iolist_to_binary(zstd:decompress(unhex(H))) end).
