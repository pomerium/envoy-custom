load("@envoy//bazel:envoy_build_system.bzl", "envoy_cc_test")

def channel_filter_conformance_test(
        name,
        extension,
        config,
        config_uses_internal_api_deps = False):
    _extension = extension if config_uses_internal_api_deps == False else extension + "_no_internal_api_deps"
    envoy_cc_test(
        name = "channel_filter_conformance_test_" + name,
        linkopts = [
            "-Wl,-E",
        ],
        repository = "@envoy",
        data = [_extension],
        deps = [
            config,
            "@pomerium_envoy//test/conformance:channel_filter_conformance_test",
            "@pomerium_envoy//source/extensions/bootstrap/dynamic_extension_loader",
            Label(_extension).relative("_%s_deps_lib" % Label(_extension).name),
        ],
        shard_count = 12,
    )
