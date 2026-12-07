libgensiooshcpp = library(
    'gensiooshcpp',
    sources: ['gensioosh.cc'],
    include_directories: [top_inc, inc_inc, cplusplus_inc],
    cpp_args: [
        '-DBUILDING_GENSIOOSHCPP_DLL',
    ],
    install: true,
    soversion: soversion,
    version: libversion,
    link_with: [libgensioosh],
)

pkg.generate(
    libgensiooshcpp,
    name: 'libgensiooshcpp',
    requires: [libgensio],
    description: 'A C++ wrapper for the OS handler library for gensio',
)

libgensiocpp = library(
    'gensiocpp',
    sources: ['gensio.cc'],
    include_directories: [top_inc, inc_inc, cplusplus_inc],
    cpp_args: [
        '-DBUILDING_GENSIOCPP_DLL',
    ],
    install: true,
    soversion: soversion,
    version: libversion,
    link_with: [libgensiooshcpp, libgensioosh, libgensio],
)

pkg.generate(
    libgensiocpp,
    name: 'libgensiocpp',
    requires: [libgensiooshcpp, libgensio],
    description: 'A C++ wrapper for the gensio library',
)

libgensiomdnscpp = library(
    'gensiomdnscpp',
    sources: ['gensiomdns.cc'],
    include_directories: [top_inc, inc_inc, cplusplus_inc],
    cpp_args: [
        '-DBUILDING_GENSIOMDNSCPP_DLL',
    ],
    install: true,
    soversion: soversion,
    version: libversion,
    link_with: [libgensiomdns, libgensiooshcpp, libgensioosh, libgensiocpp],
)
pkg.generate(
    libgensiomdnscpp,
    name: 'libgensiomdnscpp',
    requires: [libgensiomdns, libgensiooshcpp],
    description: 'A C++ wrapper for the gensio library to abstract MDNS interfaces',
)
