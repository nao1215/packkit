%% Runs a function under a memory and time cap for
%% test/packkit/zstd_hostile_test.gleam.
-module(packkit_capped_ffi).
-export([run/1, on_javascript/0]).

on_javascript() -> false.

%% 128 MiB of heap and 4 seconds, below eunit's limit of 5.
run(Fun) ->
    {Pid, Ref} = spawn_opt(fun() -> exit({result, Fun()}) end,
        [monitor, {max_heap_size, #{size => 128 * 1024 * 1024 div 8,
                                    kill => true, error_logger => false}}]),
    receive
        {'DOWN', Ref, process, Pid, {result, Result}} -> {ok, Result};
        {'DOWN', Ref, process, Pid, _} -> {error, nil}
    after 4000 ->
        exit(Pid, kill),
        receive {'DOWN', Ref, process, Pid, _} -> {error, nil} end
    end.
